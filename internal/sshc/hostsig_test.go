package sshc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"math/big"
	"testing"
)

// verifyHostSig with real ECDSA and RSA keys (security audit A-04): valid
// signatures pass; a curve name that does not match the key type, an
// oversized RSA modulus and a wrong signature are rejected.
func TestVerifyHostSigKeys(t *testing.T) {
	data := []byte("exchange hash")
	sum := sha256.Sum256(data)

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	q := elliptic.Marshal(elliptic.P256(), ek.X, ek.Y) //nolint:staticcheck
	r, s, _ := ecdsa.Sign(rand.Reader, ek, sum[:])
	esig := newMsg(0).str("ecdsa-sha2-nistp256").string(newMsg(0).mpint(r).mpint(s).b[1:]).b[1:]
	blob := func(curve string) []byte {
		return newMsg(0).str("ecdsa-sha2-nistp256").str(curve).string(q).b[1:]
	}
	if err := verifyHostSig("ecdsa-sha2-nistp256", blob("nistp256"), data, esig); err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	if verifyHostSig("ecdsa-sha2-nistp256", blob("nistp384"), data, esig) == nil {
		t.Fatal("curve name mismatch accepted")
	}
	if verifyHostSig("ecdsa-sha2-nistp256", blob("nistp256"), []byte("other"), esig) == nil {
		t.Fatal("wrong ecdsa signature accepted")
	}

	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rblob := newMsg(0).str("ssh-rsa").mpint(big.NewInt(int64(rk.E))).mpint(rk.N).b[1:]
	rs, _ := rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, sum[:])
	rsig := newMsg(0).str("rsa-sha2-256").string(rs).b[1:]
	if err := verifyHostSig("rsa-sha2-256", rblob, data, rsig); err != nil {
		t.Fatalf("rsa: %v", err)
	}
	huge := new(big.Int).Lsh(big.NewInt(1), 8200)
	hblob := newMsg(0).str("ssh-rsa").mpint(big.NewInt(65537)).mpint(huge.Add(huge, big.NewInt(1))).b[1:]
	if verifyHostSig("rsa-sha2-256", hblob, data, rsig) == nil {
		t.Fatal("RSA modulus > 8192 bits accepted")
	}
}
