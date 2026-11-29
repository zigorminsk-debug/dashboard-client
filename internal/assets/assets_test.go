package assets

import (
	"bytes"
	"testing"
)

func TestICO(t *testing.T) {
	ico := ICO(ColorOK, 16, 32, 256)
	if len(ico) < 100 || ico[2] != 1 || ico[4] != 3 {
		t.Fatalf("bad ICO header: % x", ico[:6])
	}
}

func TestWav(t *testing.T) {
	w := AlarmSound()
	if !bytes.HasPrefix(w, []byte("RIFF")) || !bytes.Contains(w[:16], []byte("WAVE")) {
		t.Fatal("bad wav")
	}
}
