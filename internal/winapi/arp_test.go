package winapi

import (
	"encoding/binary"
	"testing"
)

func TestParseIPNetTable(t *testing.T) {
	row := func(mac []byte, ip [4]byte, typ uint32) []byte {
		r := make([]byte, 24)
		binary.LittleEndian.PutUint32(r[0:], 7)
		binary.LittleEndian.PutUint32(r[4:], uint32(len(mac)))
		copy(r[8:], mac)
		copy(r[16:], ip[:])
		binary.LittleEndian.PutUint32(r[20:], typ)
		return r
	}
	buf := []byte{3, 0, 0, 0}
	buf = append(buf, row([]byte{0x4c, 0x5e, 0x0c, 1, 2, 3}, [4]byte{192, 168, 1, 1}, 3)...)
	buf = append(buf, row([]byte{0, 0, 0, 0, 0, 0}, [4]byte{192, 168, 1, 9}, 2)...) // invalid
	buf = append(buf, row([]byte{0x00, 0x11, 0x32, 9, 8, 7}, [4]byte{192, 168, 1, 20}, 4)...)
	got := parseIPNetTable(buf)
	if len(got) != 2 || got[0].IP.String() != "192.168.1.1" || got[0].MAC.String() != "4c:5e:0c:01:02:03" ||
		got[1].IP.String() != "192.168.1.20" || !got[1].Static {
		t.Fatalf("unexpected %+v", got)
	}
	if parseIPNetTable([]byte{9, 0, 0, 0, 1}) != nil { // truncated
		t.Fatal("truncated table must give no rows")
	}
}
