package agent

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/nacl/secretbox"
)

// Данные реального сервера (RustDesk 1.5.5+73): enc_id профиля службы
// ServiceProfiles\LocalService и MachineGuid — GUI показывает ID 432430822.
const (
	rdEnc  = "00AUgU8XrXsIdvBgJG2gvim5fnKjkt0FqEPNaXbYCKd4bNyMu9Lum46tm9ORs1+km7EW4="
	rdGuid = "71f263cb-5e7c-478d-8443-08254b0f2347"
)

func rdKey(guid string) (k [32]byte) {
	copy(k[:], guid)
	return
}

func rdByteList(b []byte) string {
	s := make([]string, len(b))
	for i, c := range b {
		s[i] = strconv.Itoa(int(c))
	}
	return strings.Join(s, ",")
}

func TestDecryptRustDeskIDReal(t *testing.T) {
	if got := decryptRustDeskID(rdEnc, rdGuid, ""); got != "432430822" {
		t.Fatalf("decryptRustDeskID() = %q, want 432430822", got)
	}
}

func TestDecryptRustDeskIDFormats(t *testing.T) {
	key := rdKey(rdGuid)
	// формат v1: 0x01 ‖ nonce ‖ secretbox
	var nonce [24]byte
	nonce[0] = 7
	payload := append([]byte{1}, nonce[:]...)
	payload = append(payload, secretbox.Seal(nil, []byte("123456789"), &nonce, &key)...)
	enc := "00" + base64.StdEncoding.EncodeToString(payload)
	if got := decryptRustDeskID(enc, rdGuid, ""); got != "123456789" {
		t.Fatalf("v1: got %q, want 123456789", got)
	}
	// legacy: нулевой nonce, без байта формата
	var zero [24]byte
	enc = "00" + base64.StdEncoding.EncodeToString(secretbox.Seal(nil, []byte("99887766"), &zero, &key))
	if got := decryptRustDeskID(enc, rdGuid, ""); got != "99887766" {
		t.Fatalf("legacy: got %q, want 99887766", got)
	}
}

func TestDecryptRustDeskIDPKFallback(t *testing.T) {
	pk := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32}
	var key [32]byte
	copy(key[:], pk)
	var zero [24]byte
	enc := "00" + base64.StdEncoding.EncodeToString(secretbox.Seal(nil, []byte("55667788"), &zero, &key))
	// шифровали pk, а guid чужой — должен сработать запасной ключ из key_pair
	if got := decryptRustDeskID(enc, "00000000-0000-0000-0000-000000000000", rdByteList(pk)); got != "55667788" {
		t.Fatalf("pk fallback: got %q, want 55667788", got)
	}
	// неверный guid и пустой pk — расшифровать неччем
	if got := decryptRustDeskID(enc, "00000000-0000-0000-0000-000000000000", ""); got != "" {
		t.Fatalf("wrong key: got %q, want empty", got)
	}
}

func TestDecryptRustDeskIDJunk(t *testing.T) {
	for _, tc := range []struct {
		enc, guid, pk string
	}{
		{"", rdGuid, ""},
		{"bm90LWVuYw==", rdGuid, ""},                        // без префикса 00
		{"00bm90LWVuYw==", rdGuid, ""},                      // мусор после 00
		{rdEnc, "00000000-0000-0000-0000-000000000000", ""}, // неверный ключ
	} {
		if got := decryptRustDeskID(tc.enc, tc.guid, tc.pk); got != "" {
			t.Errorf("decryptRustDeskID(%q, ...) = %q, want empty", tc.enc, got)
		}
	}
	// несколько кандидатов: первый неверный, второй — настоящий
	if got := decryptRustDeskID("00YWJjZA==|"+rdEnc, rdGuid, ""); got != "432430822" {
		t.Fatalf("multi: got %q, want 432430822", got)
	}
	// plaintext с недопустимым символом (пробел) отбрасывается валидацией
	key := rdKey(rdGuid)
	var zero [24]byte
	enc := "00" + base64.StdEncoding.EncodeToString(secretbox.Seal(nil, []byte("ab cd"), &zero, &key))
	if got := decryptRustDeskID(enc, rdGuid, ""); got != "" {
		t.Fatalf("invalid charset: got %q, want empty", got)
	}
}
