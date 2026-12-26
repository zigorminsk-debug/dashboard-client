package webpush

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// RFC 8291, Appendix A: the complete example — the same keys, salt and
// secret must give exactly the published message.
func TestEncryptRFC8291(t *testing.T) {
	asPriv, _ := decodeB64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
	as, err := ecdh.P256().NewPrivateKey(asPriv)
	if err != nil {
		t.Fatal(err)
	}
	if got := b64.EncodeToString(as.PublicKey().Bytes()); got != "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8" {
		t.Fatalf("as public: %s", got)
	}
	salt, _ := decodeB64("DGv6ra1nlYgDCS1FRnbzlw")
	body, err := encrypt([]byte("When I grow up, I want to be a watermelon"),
		"BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
		"BTBZMqHH6r4Tts7J_aSIgg", salt, as)
	if err != nil {
		t.Fatal(err)
	}
	want := "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	if got := b64.EncodeToString(body); got != want {
		t.Fatalf("message:\n got %s\nwant %s", got, want)
	}
	// padded base64 of some browsers is accepted too
	if _, err := encrypt([]byte("x"), "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4=", "BTBZMqHH6r4Tts7J_aSIgg==", salt, as); err != nil {
		t.Fatal(err)
	}
	if _, err := encrypt(make([]byte, MaxPayload+1), "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "BTBZMqHH6r4Tts7J_aSIgg", salt, as); err == nil {
		t.Fatal("oversized payload must be refused")
	}
	if _, err := encrypt([]byte("x"), "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "c2hvcnQ", salt, as); err == nil {
		t.Fatal("auth of wrong length must be refused")
	}
}

// VAPID: the JWT is ES256 over header.claims, verifiable with the public
// key from k=; aud is the origin of the endpoint.
func TestVAPID(t *testing.T) {
	priv, pub, err := GenerateVAPID()
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseVAPID(priv)
	if err != nil {
		t.Fatal(err)
	}
	if k.PublicKey() != pub {
		t.Fatal("public key mismatch")
	}
	h, err := k.Authorization("https://fcm.googleapis.com/fcm/send/abc", "mailto:a@b.c", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "vapid t=") || !strings.HasSuffix(h, ", k="+pub) {
		t.Fatalf("header: %s", h)
	}
	jwt := strings.TrimSuffix(strings.TrimPrefix(h, "vapid t="), ", k="+pub)
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt: %s", jwt)
	}
	cl, _ := decodeB64(parts[1])
	var c map[string]interface{}
	json.Unmarshal(cl, &c)
	if c["aud"] != "https://fcm.googleapis.com" || c["sub"] != "mailto:a@b.c" || c["exp"].(float64) != 1700000000+12*3600 {
		t.Fatalf("claims: %v", c)
	}
	sig, _ := decodeB64(parts[2])
	raw, _ := decodeB64(pub)
	pk := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(raw[1:33]), Y: new(big.Int).SetBytes(raw[33:])}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(pk, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("signature does not verify")
	}
	if _, err := ParseVAPID("not-a-key"); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestAllowedEndpoint(t *testing.T) {
	for _, ok := range []string{
		"https://fcm.googleapis.com/fcm/send/xyz:APA91",
		"https://updates.push.services.mozilla.com/wpush/v2/gAAAA",
		"https://fcm.googleapis.com:443/wp/abc",
	} {
		if err := AllowedEndpoint(ok); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://fcm.googleapis.com/fcm/send/x",
		"https://192.168.1.10/fcm/send/x",
		"https://fcm.googleapis.com.evil.ru/x",
		"https://evilpush.services.mozilla.com.ru/x",
		"https://fcm.googleapis.com:8443/x",
		"https://user@fcm.googleapis.com/x",
		"https://localhost/x",
		"",
	} {
		if AllowedEndpoint(bad) == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
}

// Send: headers of RFC 8030/8291/8292 and the status handling; the endpoint
// check is part of Send, so a local test server is refused.
func TestSend(t *testing.T) {
	priv, _, _ := GenerateVAPID()
	k, _ := ParseVAPID(priv)
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	p256dh := b64.EncodeToString(ua.PublicKey().Bytes())
	auth := b64.EncodeToString([]byte("0123456789abcdef"))

	var got *http.Request
	var body []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(201)
	}))
	defer srv.Close()

	// a local server is not a push service
	if _, err := Send(context.Background(), srv.Client(), k, "mailto:x@y.z", Message{Endpoint: srv.URL + "/x", P256dh: p256dh, Auth: auth, Payload: []byte("hi")}); err == nil {
		t.Fatal("local endpoint must be refused")
	}

	// the same request through a transport that redirects fcm.googleapis.com to the test server
	cl := srv.Client()
	tr := cl.Transport.(*http.Transport).Clone()
	tr.DialContext = nil
	cl = &http.Client{Transport: rewrite{tr, srv.URL}}
	st, err := Send(context.Background(), cl, k, "mailto:x@y.z", Message{Endpoint: "https://fcm.googleapis.com/fcm/send/abc", P256dh: p256dh, Auth: auth, Payload: []byte(`{"title":"t"}`), Urgency: "high", TTL: time.Hour, Topic: "a1"})
	if err != nil || st != 201 {
		t.Fatalf("send: %d %v", st, err)
	}
	if got.Header.Get("Content-Encoding") != "aes128gcm" || got.Header.Get("TTL") != "3600" || got.Header.Get("Urgency") != "high" || got.Header.Get("Topic") != "a1" ||
		!strings.HasPrefix(got.Header.Get("Authorization"), "vapid t=") {
		t.Fatalf("headers: %v", got.Header)
	}
	if len(body) != 86+len(`{"title":"t"}`)+1+16 {
		t.Fatalf("body length %d", len(body))
	}
}

// rewrite sends every request to the test server (keeps the path).
type rewrite struct {
	tr   *http.Transport
	base string
}

func (r rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	u := *req.URL
	nu, _ := http.NewRequest(req.Method, r.base+u.Path, req.Body)
	nu.Header = req.Header
	return r.tr.RoundTrip(nu.WithContext(req.Context()))
}
