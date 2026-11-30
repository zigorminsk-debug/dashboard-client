package winapi

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// ParseSMBIOSUUID extracts the system UUID (SMBIOS structure type 1, the
// motherboard / virtual machine BIOS UUID, the same as
// «wmic csproduct get uuid») from the raw table returned by
// GetSystemFirmwareTable('RSMB'): an 8-byte header (calling method, major,
// minor, DMI revision, length) followed by the structures. "" when absent
// or a known placeholder of cheap boards (all zeros, all FF, 03000200-…).
func ParseSMBIOSUUID(raw []byte) string {
	if len(raw) < 8 {
		return ""
	}
	major, minor := raw[1], raw[2]
	n := int(binary.LittleEndian.Uint32(raw[4:8]))
	data := raw[8:]
	if n < len(data) {
		data = data[:n]
	}
	for i := 0; i+4 <= len(data); {
		typ, ln := data[i], int(data[i+1])
		if ln < 4 || i+ln > len(data) {
			return ""
		}
		if typ == 1 && ln >= 0x19 {
			return formatUUID(data[i+8:i+24], major > 2 || (major == 2 && minor >= 6))
		}
		if typ == 127 { // end of table
			return ""
		}
		// skip the formatted area and the string set (ends with two zeros)
		j := i + ln
		for j+1 < len(data) && !(data[j] == 0 && data[j+1] == 0) {
			j++
		}
		i = j + 2
	}
	return ""
}

func formatUUID(u []byte, littleEndian bool) string {
	b := append([]byte(nil), u...)
	if littleEndian { // SMBIOS 2.6+: the first three fields are little-endian
		b[0], b[1], b[2], b[3] = b[3], b[2], b[1], b[0]
		b[4], b[5] = b[5], b[4]
		b[6], b[7] = b[7], b[6]
	}
	s := strings.ToUpper(fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]))
	if !ValidHardwareUUID(s) {
		return ""
	}
	return s
}

// ValidHardwareUUID rejects empty and placeholder UUIDs that many boards
// share (then they identify nothing).
func ValidHardwareUUID(s string) bool {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) != 36 {
		return false
	}
	h := strings.ReplaceAll(s, "-", "")
	if strings.Trim(h, "0") == "" || strings.Trim(h, "F") == "" {
		return false
	}
	switch s {
	case "03000200-0400-0500-0006-000700080009", "00020003-0004-0005-0006-000700080009",
		"12345678-1234-5678-90AB-CDDEEFAABBCC", "4C4C4544-0000-1010-8000-80C04F202020":
		return false
	}
	return true
}
