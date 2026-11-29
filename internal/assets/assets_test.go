package assets

import (
	"bytes"
	"testing"
)

func TestICO(t *testing.T) {
	ico := ICO(StyleApp, 16, 32, 256)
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

func TestTrayIcon(t *testing.T) {
	ico := TrayIcon(ColorError)
	if ico[4] != 4 || ico[6] != 16 {
		t.Fatalf("tray icon must contain 4 sizes starting with 16: % x", ico[:8])
	}
	img := Render(32, StatusStyle(ColorError))
	if c := img.RGBAAt(16, 1); c.A == 0 || c.R < c.G {
		t.Fatalf("tray ring must be status coloured, got %v", c)
	}
	if c := img.RGBAAt(0, 0); c.A != 0 {
		t.Fatal("corner must be transparent")
	}
}
