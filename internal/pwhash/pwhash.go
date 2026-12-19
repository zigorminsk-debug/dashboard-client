// Package pwhash hashes the passwords of the local console accounts (1.0.45):
// PBKDF2-HMAC-SHA256 with a random salt (RFC 8018; written here because the
// project uses the standard library of Go 1.20 only, crypto/pbkdf2 came in
// Go 1.24).
//
// Zentrix CSL hashes a password once, when the administrator sets it; the
// password itself is not stored anywhere and never goes to the agents — they
// receive only the hash. Format:
//
//	pbkdf2-sha256$<iterations>$<salt, base64>$<key, base64>
package pwhash

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	prefix = "pbkdf2-sha256"
	// Iterations: about 0.1 s on an ordinary server — slow enough against
	// guessing from a stolen hash, fast enough for a login.
	Iterations    = 210000
	minIterations = 10000
	maxIterations = 5000000
	saltLen       = 16
	keyLen        = 32
)

var b64 = base64.RawStdEncoding

// Key: PBKDF2-HMAC-SHA256 (RFC 8018, section 5.2).
func Key(password, salt []byte, iter, n int) []byte {
	prf := hmac.New(sha256.New, password)
	hl := prf.Size()
	blocks := (n + hl - 1) / hl
	out := make([]byte, 0, blocks*hl)
	buf := make([]byte, 4)
	u := make([]byte, hl)
	for b := 1; b <= blocks; b++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf, uint32(b))
		prf.Write(buf)
		u = prf.Sum(u[:0])
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:n]
}

// Hash returns the encoded hash of a password with a new random salt.
func Hash(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	k := Key([]byte(password), salt, Iterations, keyLen)
	return fmt.Sprintf("%s$%d$%s$%s", prefix, Iterations, b64.EncodeToString(salt), b64.EncodeToString(k)), nil
}

type parsed struct {
	iter      int
	salt, key []byte
}

func parse(enc string) (parsed, error) {
	f := strings.Split(enc, "$")
	if len(f) != 4 || f[0] != prefix {
		return parsed{}, errors.New("неизвестный формат хэша")
	}
	iter, err := strconv.Atoi(f[1])
	if err != nil || iter < minIterations || iter > maxIterations {
		return parsed{}, errors.New("неверное число итераций")
	}
	salt, err1 := b64.DecodeString(f[2])
	key, err2 := b64.DecodeString(f[3])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(salt) > 64 || len(key) < 16 || len(key) > 64 {
		return parsed{}, errors.New("повреждённый хэш")
	}
	return parsed{iter, salt, key}, nil
}

// Valid tells whether enc is a well-formed hash (checked before it is stored
// or accepted from Zentrix CSL).
func Valid(enc string) bool {
	_, err := parse(enc)
	return err == nil
}

// Verify checks a password against an encoded hash (constant time).
func Verify(password, enc string) bool {
	p, err := parse(enc)
	if err != nil {
		return false
	}
	k := Key([]byte(password), p.salt, p.iter, len(p.key))
	return subtle.ConstantTimeCompare(k, p.key) == 1
}
