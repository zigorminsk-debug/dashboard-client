package winapi

import (
	"encoding/binary"
	"testing"
)

func smbiosTable(major, minor byte, uuid []byte) []byte {
	var body []byte
	// type 0 (BIOS), formatted length 4, one string
	body = append(body, 0, 4, 0, 0)
	body = append(body, []byte("Vendor\x00\x00")...)
	// type 1 (System), formatted length 0x1B: header 4 + 4 string indexes + UUID 16 + wake 1 + 2
	t1 := []byte{1, 0x1B, 1, 0, 1, 2, 3, 4}
	t1 = append(t1, uuid...)
	t1 = append(t1, 6, 0, 0)
	body = append(body, t1...)
	body = append(body, []byte("Maker\x00\x00")...)
	body = append(body, 127, 4, 2, 0, 0, 0)
	h := []byte{0, major, minor, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(h[4:], uint32(len(body)))
	return append(h, body...)
}

func TestParseSMBIOSUUID(t *testing.T) {
	u := []byte{0x44, 0x45, 0x4C, 0x4C, 0x34, 0x00, 0x10, 0x52, 0x80, 0x36, 0xB4, 0xC0, 0x4F, 0x4A, 0x31, 0x32}
	if got := ParseSMBIOSUUID(smbiosTable(3, 2, u)); got != "4C4C4544-0034-5210-8036-B4C04F4A3132" {
		t.Fatalf("SMBIOS 3.2 (little-endian fields): %s", got)
	}
	if got := ParseSMBIOSUUID(smbiosTable(2, 4, u)); got != "44454C4C-3400-1052-8036-B4C04F4A3132" {
		t.Fatalf("SMBIOS 2.4 (big-endian): %s", got)
	}
	ff := make([]byte, 16)
	for i := range ff {
		ff[i] = 0xFF
	}
	if got := ParseSMBIOSUUID(smbiosTable(3, 0, ff)); got != "" {
		t.Fatalf("placeholder must be rejected: %s", got)
	}
	if got := ParseSMBIOSUUID([]byte{1, 2}); got != "" {
		t.Fatal("short table")
	}
	if ValidHardwareUUID("03000200-0400-0500-0006-000700080009") {
		t.Fatal("well-known placeholder of cheap boards")
	}
}
