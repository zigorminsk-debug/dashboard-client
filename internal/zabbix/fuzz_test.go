package zabbix

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"strings"
	"testing"
)

func header(flags byte, body []byte, raw uint32) []byte {
	b := append([]byte("ZBXD"), flags)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(body)))
	b = binary.LittleEndian.AppendUint32(b, raw)
	return append(b, body...)
}

// A-14: a compressed answer must not inflate beyond the limit, whatever
// size the agent declares.
func TestCompressedAnswerBomb(t *testing.T) {
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	chunk := bytes.Repeat([]byte{0}, 1<<20)
	for i := 0; i < 64; i++ { // 64 MB of zeros → ~64 KB compressed
		w.Write(chunk)
	}
	w.Close()
	// the agent declares the real size: above the limit
	if _, err := decode(header(0x03, z.Bytes(), 64<<20)); err == nil {
		t.Fatal("64 MB answer accepted")
	}
	// the agent lies about the size: the output stops at the declared size
	if _, err := decode(header(0x03, z.Bytes(), 1000)); err == nil || !strings.Contains(err.Error(), "больше заявленного") {
		t.Fatalf("lying size: %v", err)
	}
	// a normal compressed answer still works
	var ok bytes.Buffer
	w = zlib.NewWriter(&ok)
	w.Write([]byte("Windows Server 2019"))
	w.Close()
	if v, err := decode(header(0x03, ok.Bytes(), 19)); err != nil || v != "Windows Server 2019" {
		t.Fatalf("compressed: %q %v", v, err)
	}
}

// Fuzz (audit stage 3): decode must not panic on any answer.
func FuzzDecode(f *testing.F) {
	f.Add(header(0x01, []byte("1"), 0))
	f.Add([]byte("ZBX_NOTSUPPORTED\x00Unsupported item key."))
	f.Add(append(append([]byte("ZBXD"), 0x05), make([]byte, 16)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := decode(b)
		if err == nil && len(v) > len(b)+maxValue {
			t.Fatalf("value of %d bytes", len(v))
		}
	})
}
