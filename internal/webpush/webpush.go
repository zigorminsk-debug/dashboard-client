// Package webpush sends Web Push notifications (RFC 8030) to browsers —
// Chrome on Android receives them through Google FCM — with the payload
// encrypted end to end (RFC 8291, aes128gcm of RFC 8188) and the sender
// identified by its own VAPID key pair (RFC 8292). No Firebase project and no
// Google credentials are needed: the push service only sees an encrypted
// blob, its size and time. Standard library only (Go 1.20: crypto/ecdh).
package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// recordSize is the rs of the single aes128gcm record (RFC 8291 uses 4096).
const recordSize = 4096

// MaxPayload is the largest plaintext that fits into one record: push
// services must accept at least 4096 bytes of body; the header takes 86
// bytes, the GCM tag 16 and the padding delimiter 1.
const MaxPayload = recordSize - 86 - 16 - 1

var b64 = base64.RawURLEncoding

// decodeB64 accepts base64url with or without padding (browsers differ).
func decodeB64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	return b64.DecodeString(s)
}

// GenerateVAPID creates a new P-256 key pair; the private key is returned
// as the base64url raw scalar (32 bytes), the public key as the base64url
// uncompressed point (65 bytes) — the applicationServerKey of the browser.
func GenerateVAPID() (priv, pub string, err error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return b64.EncodeToString(k.Bytes()), b64.EncodeToString(k.PublicKey().Bytes()), nil
}

// VAPIDKey is a parsed VAPID private key.
type VAPIDKey struct {
	ecdsa *ecdsa.PrivateKey
	pub   []byte // uncompressed point
}

// ParseVAPID parses the base64url raw private scalar of GenerateVAPID.
func ParseVAPID(priv string) (*VAPIDKey, error) {
	raw, err := decodeB64(priv)
	if err != nil {
		return nil, fmt.Errorf("vapid: %w", err)
	}
	k, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("vapid: %w", err)
	}
	pub := k.PublicKey().Bytes()
	ek := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(pub[1:33]), Y: new(big.Int).SetBytes(pub[33:])},
		D:         new(big.Int).SetBytes(raw),
	}
	return &VAPIDKey{ecdsa: ek, pub: pub}, nil
}

// PublicKey returns the base64url uncompressed public key.
func (k *VAPIDKey) PublicKey() string { return b64.EncodeToString(k.pub) }

// Authorization returns the value of the Authorization header for a push
// endpoint (RFC 8292): «vapid t=<JWT ES256>, k=<public key>». The JWT
// audience is the origin of the endpoint; exp at most 24 h ahead.
func (k *VAPIDKey) Authorization(endpoint, subject string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("vapid: неверный адрес подписки")
	}
	head := b64.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`))
	claims, _ := json.Marshal(map[string]interface{}{
		"aud": u.Scheme + "://" + u.Host,
		"exp": now.Add(12 * time.Hour).Unix(),
		"sub": subject,
	})
	signing := head + "." + b64.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, k.ecdsa, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return "vapid t=" + signing + "." + b64.EncodeToString(sig) + ", k=" + k.PublicKey(), nil
}

// hkdf: RFC 5869 with SHA-256 for outputs of at most 32 bytes (one block).
func hkdf(salt, ikm, info []byte, n int) []byte {
	m := hmac.New(sha256.New, salt)
	m.Write(ikm)
	prk := m.Sum(nil)
	m = hmac.New(sha256.New, prk)
	m.Write(info)
	m.Write([]byte{1})
	return m.Sum(nil)[:n]
}

// Encrypt encrypts plaintext for the subscription keys of a browser
// (p256dh — the browser public key, auth — its 16-byte secret) with a fresh
// ephemeral key and salt. The result is the complete request body.
func Encrypt(plaintext []byte, p256dh, auth string) ([]byte, error) {
	as, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return encrypt(plaintext, p256dh, auth, salt, as)
}

func encrypt(plaintext []byte, p256dh, auth string, salt []byte, as *ecdh.PrivateKey) ([]byte, error) {
	if len(plaintext) > MaxPayload {
		return nil, fmt.Errorf("webpush: сообщение %d байт, допустимо %d", len(plaintext), MaxPayload)
	}
	uaRaw, err := decodeB64(p256dh)
	if err != nil {
		return nil, fmt.Errorf("webpush: p256dh: %w", err)
	}
	ua, err := ecdh.P256().NewPublicKey(uaRaw)
	if err != nil {
		return nil, fmt.Errorf("webpush: p256dh: %w", err)
	}
	secret, err := decodeB64(auth)
	if err != nil || len(secret) != 16 {
		return nil, errors.New("webpush: auth должен быть 16 байт")
	}
	shared, err := as.ECDH(ua)
	if err != nil {
		return nil, err
	}
	asPub := as.PublicKey().Bytes()
	keyInfo := append(append([]byte("WebPush: info\x00"), uaRaw...), asPub...)
	ikm := hkdf(secret, shared, keyInfo, 32)
	cek := hkdf(salt, ikm, []byte("Content-Encoding: aes128gcm\x00"), 16)
	nonce := hkdf(salt, ikm, []byte("Content-Encoding: nonce\x00"), 12)
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	rec := append(append([]byte{}, plaintext...), 2) // 0x02 — the last record, no padding
	var buf bytes.Buffer
	buf.Write(salt)
	binary.Write(&buf, binary.BigEndian, uint32(recordSize))
	buf.WriteByte(byte(len(asPub)))
	buf.Write(asPub)
	buf.Write(gcm.Seal(nil, nonce, rec, nil))
	return buf.Bytes(), nil
}

// AllowedEndpoint: only push services of the browsers — Google FCM (Chrome,
// Edge, Samsung Internet on Android) and Mozilla (Firefox). Anything else is
// refused: a forged subscription must not make the panel send requests into
// the local network (SSRF) or to arbitrary hosts.
func AllowedEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("адрес подписки должен быть https://")
	}
	if u.Port() != "" && u.Port() != "443" {
		return errors.New("адрес подписки: нестандартный порт")
	}
	h := strings.ToLower(u.Hostname())
	if h == "fcm.googleapis.com" || h == "push.services.mozilla.com" || strings.HasSuffix(h, ".push.services.mozilla.com") {
		return nil
	}
	return fmt.Errorf("служба уведомлений %s не поддерживается (только Google FCM и Mozilla)", h)
}

// Message is one notification to send.
type Message struct {
	Endpoint string
	P256dh   string
	Auth     string
	Payload  []byte
	TTL      time.Duration // how long the push service keeps it for an offline phone
	Urgency  string        // very-low, low, normal, high (high wakes Android from Doze)
	Topic    string        // replaces a not yet delivered message with the same topic
}

// Send encrypts and posts the message. It returns the HTTP status of the push
// service: 201 — accepted; 404/410 — the subscription is gone (unsubscribe
// the device); 403 — the VAPID key does not match the subscription.
func Send(ctx context.Context, cl *http.Client, key *VAPIDKey, subject string, m Message) (int, error) {
	if err := AllowedEndpoint(m.Endpoint); err != nil {
		return 0, err
	}
	body, err := Encrypt(m.Payload, m.P256dh, m.Auth)
	if err != nil {
		return 0, err
	}
	authz, err := key.Authorization(m.Endpoint, subject, time.Now())
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", m.Endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	ttl := int(m.TTL / time.Second)
	if ttl <= 0 {
		ttl = 86400
	}
	req.Header.Set("TTL", strconv.Itoa(ttl))
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", authz)
	if m.Urgency != "" {
		req.Header.Set("Urgency", m.Urgency)
	}
	if m.Topic != "" {
		req.Header.Set("Topic", m.Topic)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp.StatusCode, nil
	}
	return resp.StatusCode, fmt.Errorf("служба уведомлений ответила %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
}
