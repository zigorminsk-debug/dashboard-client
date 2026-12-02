package sshc

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"math/big"
)

var (
	kexAlgos = []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
		"diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1"}
	hostKeyAlgos = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"rsa-sha2-256", "rsa-sha2-512", "ssh-rsa"}
)

// RFC 3526 group 14 (2048-bit MODP).
var group14P, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)

func kexHash(algo string) func() hash.Hash {
	switch algo {
	case "diffie-hellman-group14-sha1":
		return sha1.New
	case "ecdh-sha2-nistp384":
		return sha512.New384
	}
	return sha256.New
}

// Fingerprint returns the OpenSSH-style SHA256 fingerprint of a host key blob.
func Fingerprint(blob []byte) string {
	s := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

type kexResult struct {
	K, H    []byte // K encoded as mpint
	hostKey []byte
}

// clientKex performs the key exchange after both KEXINITs were exchanged.
func (t *transport) clientKex(algo string, hashInput []byte, hostKeyAlgo string) (*kexResult, error) {
	h := kexHash(algo)
	var (
		init     []byte
		finish   func(r *reader) (pubS, K []byte, err error)
		pubCEnc  []byte
		isDH     bool
		dhX, dhE *big.Int
	)
	switch algo {
	case "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384":
		var curve ecdh.Curve
		switch algo {
		case "ecdh-sha2-nistp256":
			curve = ecdh.P256()
		case "ecdh-sha2-nistp384":
			curve = ecdh.P384()
		default:
			curve = ecdh.X25519()
		}
		priv, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		pubCEnc = priv.PublicKey().Bytes()
		init = newMsg(msgKexReply30).string(pubCEnc).b
		finish = func(r *reader) ([]byte, []byte, error) {
			qs := r.string()
			pub, err := curve.NewPublicKey(qs)
			if err != nil {
				return nil, nil, fmt.Errorf("ssh: неверный ключ сервера: %v", err)
			}
			secret, err := priv.ECDH(pub)
			if err != nil {
				return nil, nil, err
			}
			return qs, mpintBytes(secret), nil
		}
	case "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1":
		isDH = true
		x, err := rand.Int(rand.Reader, new(big.Int).Sub(group14P, big.NewInt(2)))
		if err != nil {
			return nil, err
		}
		dhX = x.Add(x, big.NewInt(1))
		dhE = new(big.Int).Exp(big.NewInt(2), dhX, group14P)
		init = newMsg(msgKexReply30).mpint(dhE).b
		finish = func(r *reader) ([]byte, []byte, error) {
			f := r.mpint()
			if f.Cmp(big.NewInt(1)) <= 0 || f.Cmp(new(big.Int).Sub(group14P, big.NewInt(1))) >= 0 {
				return nil, nil, errors.New("ssh: неверное значение DH от сервера")
			}
			K := new(big.Int).Exp(f, dhX, group14P)
			return appendMpint(nil, f), appendMpint(nil, K), nil
		}
	default:
		return nil, fmt.Errorf("ssh: алгоритм %s не поддерживается", algo)
	}
	if err := t.writePacket(init); err != nil {
		return nil, err
	}
	p, err := t.readMsg()
	if err != nil {
		return nil, err
	}
	if p[0] != msgKexReply31 {
		return nil, fmt.Errorf("ssh: неожиданное сообщение %d при обмене ключами", p[0])
	}
	r := &reader{b: p[1:]}
	hostKey := r.string()
	pubS, K, err := finish(r)
	if err != nil {
		return nil, err
	}
	sig := r.string()
	if r.err != nil {
		return nil, r.err
	}
	d := h()
	d.Write(hashInput) // V_C, V_S, I_C, I_S
	d.Write(newMsg(0).string(hostKey).b[1:])
	if isDH {
		d.Write(appendMpint(nil, dhE))
		d.Write(pubS) // already an mpint
	} else {
		d.Write(newMsg(0).string(pubCEnc).b[1:])
		d.Write(newMsg(0).string(pubS).b[1:])
	}
	d.Write(K)
	H := d.Sum(nil)
	if err := verifyHostSig(hostKeyAlgo, hostKey, H, sig); err != nil {
		return nil, err
	}
	return &kexResult{K: K, H: H, hostKey: hostKey}, nil
}

// verifyHostSig checks the server signature over the exchange hash.
func verifyHostSig(algo string, blob, data, sigBlob []byte) error {
	kr := &reader{b: blob}
	keyType := kr.str()
	sr := &reader{b: sigBlob}
	sigType := sr.str()
	sig := sr.string()
	if kr.err != nil || sr.err != nil {
		return errors.New("ssh: неверный формат ключа сервера")
	}
	bad := errors.New("ssh: подпись сервера не прошла проверку")
	switch keyType {
	case "ssh-ed25519":
		pk := kr.string()
		if len(pk) != ed25519.PublicKeySize || sigType != "ssh-ed25519" {
			return bad
		}
		if !ed25519.Verify(ed25519.PublicKey(pk), data, sig) {
			return bad
		}
		return nil
	case "ssh-rsa":
		e := kr.mpint()
		n := kr.mpint()
		if kr.err != nil || !e.IsInt64() || n.BitLen() < 1024 || n.BitLen() > 8192 { // a huge modulus would make the check slow
			return bad
		}
		pub := &rsa.PublicKey{N: n, E: int(e.Int64())}
		var hf crypto.Hash
		var sum []byte
		switch sigType {
		case "rsa-sha2-256":
			s := sha256.Sum256(data)
			hf, sum = crypto.SHA256, s[:]
		case "rsa-sha2-512":
			s := sha512.Sum512(data)
			hf, sum = crypto.SHA512, s[:]
		case "ssh-rsa":
			s := sha1.Sum(data)
			hf, sum = crypto.SHA1, s[:]
		default:
			return bad
		}
		if sigType != algo {
			// the server must sign with the negotiated algorithm
			return bad
		}
		if err := rsa.VerifyPKCS1v15(pub, hf, sum, sig); err != nil {
			return bad
		}
		return nil
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curveName := kr.str() // must match the key type (RFC 5656 §3.1)
		q := kr.string()
		if "ecdsa-sha2-"+curveName != keyType {
			return bad
		}
		var curve elliptic.Curve
		var sum []byte
		switch keyType {
		case "ecdsa-sha2-nistp256":
			curve = elliptic.P256()
			s := sha256.Sum256(data)
			sum = s[:]
		case "ecdsa-sha2-nistp384":
			curve = elliptic.P384()
			s := sha512.Sum384(data)
			sum = s[:]
		default:
			curve = elliptic.P521()
			s := sha512.Sum512(data)
			sum = s[:]
		}
		x, y := elliptic.Unmarshal(curve, q) //nolint:staticcheck // stdlib-only, Go 1.20
		if x == nil || sigType != keyType {
			return bad
		}
		rs := &reader{b: sig}
		rr, ss := rs.mpint(), rs.mpint()
		if rs.err != nil {
			return bad
		}
		if !ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, sum, rr, ss) {
			return bad
		}
		return nil
	}
	return fmt.Errorf("ssh: тип ключа сервера %s не поддерживается", keyType)
}
