package agent

import (
	"encoding/base64"
	"strconv"
	"strings"

	"golang.org/x/crypto/nacl/secretbox"
)

// decryptRustDeskID достаёт ID RustDesk из поля enc_id — так его хранят сборки
// RustDesk 1.2+ (hbb_common/src/password_security.rs): строка "00" + base64,
// payload = 0x01 ‖ nonce(24) ‖ secretbox (формат v1) либо только secretbox с
// нулевым nonce (legacy). Ключ — первые 32 байта MachineGuid машины (guid),
// запасной — pk из key_pair того же конфига (32 байта через запятую, извлекает
// PowerShell). encs — один или несколько enc_id через «|»: перебираем, пока MAC
// не сойдётся; невалидный результат отбрасывается.
func decryptRustDeskID(encs, guid, pk string) string {
	var keys [][32]byte
	if guid != "" {
		var k [32]byte
		copy(k[:], guid) // как resize(KEYBYTES, 0) в Rust: усечение/дополнение нулями
		keys = append(keys, k)
	}
	if b, ok := parseByteList(pk); ok {
		var k [32]byte
		copy(k[:], b)
		keys = append(keys, k)
	}
	for _, enc := range strings.Split(encs, "|") {
		if id := openRustDeskEncID(enc, keys); validRustDeskID(id) {
			return id
		}
	}
	return ""
}

// openRustDeskEncID пробует расшифровать один enc_id всеми ключами: сначала
// формат v1 (0x01 ‖ nonce ‖ ct), затем legacy с нулевым nonce — так же, как
// open_secretbox_payload в RustDesk.
func openRustDeskEncID(enc string, keys [][32]byte) string {
	if len(enc) <= 2 || enc[:2] != "00" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(enc[2:])
	if err != nil || len(raw) == 0 {
		return ""
	}
	for i := range keys {
		key := &keys[i]
		if raw[0] == 1 && len(raw) >= 1+24+secretbox.Overhead {
			var nonce [24]byte
			copy(nonce[:], raw[1:25])
			if pt, ok := secretbox.Open(nil, raw[25:], &nonce, key); ok {
				return string(pt)
			}
		}
		var zero [24]byte
		if pt, ok := secretbox.Open(nil, raw, &zero, key); ok {
			return string(pt)
		}
	}
	return ""
}

// parseByteList разбирает «1,2,…,32» (key_pair[1] из toml) в 32 байта.
func parseByteList(s string) ([]byte, bool) {
	parts := strings.Split(s, ",")
	if len(parts) != 32 {
		return nil, false
	}
	out := make([]byte, 32)
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 || n > 255 {
			return nil, false
		}
		out[i] = byte(n)
	}
	return out, true
}

// validRustDeskID отсекает мусор: ID RustDesk — ASCII-буквы/цифры и ._- , 4–32.
func validRustDeskID(s string) bool {
	if len(s) < 4 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}
