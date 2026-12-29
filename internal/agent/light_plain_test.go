package agent

import (
	"strings"
	"testing"
)

// psPlainStdin (1.0.293): PowerShell лёгкой сборки получает скрипт текстом —
// одним блоком «& { … }» с пустой строкой в конце, без base64 и
// Invoke-Expression; переводы строк — CRLF.
func TestPsPlainStdin(t *testing.T) {
	got := psPlainStdin("if ($a) { 1 }\nelse { 2 }\r\n'x'")
	want := "& {\r\nif ($a) { 1 }\r\nelse { 2 }\r\n'x'\r\n}\r\n\r\n"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	for _, bad := range []string{"IEX", "FromBase64String", "Invoke-Expression"} {
		if strings.Contains(got, bad) {
			t.Fatalf("в stdin лёгкой сборки не должно быть %q", bad)
		}
	}
}
