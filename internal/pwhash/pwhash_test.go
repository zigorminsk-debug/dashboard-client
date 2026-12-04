package pwhash

import (
	"encoding/hex"
	"strings"
	"testing"
)

// RFC 7914, section 11 (PBKDF2-HMAC-SHA256 test vectors).
func TestKeyVectors(t *testing.T) {
	for _, v := range []struct {
		pw, salt string
		iter     int
		want     string
	}{
		{"passwd", "salt", 1, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"},
		{"Password", "NaCl", 80000, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"},
	} {
		if got := hex.EncodeToString(Key([]byte(v.pw), []byte(v.salt), v.iter, 64)); got != v.want {
			t.Errorf("%s/%s/%d: %s", v.pw, v.salt, v.iter, got)
		}
	}
}

func TestHashVerify(t *testing.T) {
	h, err := Hash("Пароль-123")
	if err != nil || !Valid(h) || !strings.HasPrefix(h, "pbkdf2-sha256$210000$") {
		t.Fatal(h, err)
	}
	h2, _ := Hash("Пароль-123")
	if h == h2 {
		t.Fatal("the same salt twice")
	}
	if !Verify("Пароль-123", h) || Verify("пароль-123", h) || Verify("", h) {
		t.Fatal("verify")
	}
	for _, bad := range []string{"", "x", "pbkdf2-sha256$1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", "md5$210000$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
		"pbkdf2-sha256$99999999$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA", "pbkdf2-sha256$210000$!!$AAAAAAAAAAAAAAAAAAAAAA"} {
		if Valid(bad) || Verify("", bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}
