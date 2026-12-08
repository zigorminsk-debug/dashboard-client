package agent

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFormatHelpTermOutput(t *testing.T) {
	const text = "Настройка протокола IP для Windows\r\n\r\nИмя компьютера . . . . . . . . . : SRV-RDP\r\n"
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"cp866", enc(t, text, cp866High)},
		{"cp1251", enc(t, text, cp1251High)},
		{"utf8", []byte(text)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := formatHelpTermOutput(tc.data)
			if got != strings.TrimRight(text, "\r\n") {
				t.Fatalf("got %q", got)
			}
		})
	}
	mixed := append([]byte("utf8: Привет\r\n"), enc(t, "Имя компьютера: SRV-RDP\r\n", cp866High)...)
	if got := formatHelpTermOutput(mixed); got != "utf8: Привет\r\nИмя компьютера: SRV-RDP" {
		t.Fatalf("mixed output: %q", got)
	}
}

func TestFormatHelpTermOutputTruncatesUTF8Safely(t *testing.T) {
	input := strings.Repeat("x", helpTermOutMax-1) + "Ё" + " tail"
	got := formatHelpTermOutput([]byte(input))
	if !utf8.ValidString(got) || got != strings.Repeat("x", helpTermOutMax-1)+"…" {
		t.Fatalf("bad truncation: valid=%v, length=%d, suffix=%q", utf8.ValidString(got), len(got), got[len(got)-8:])
	}
}
