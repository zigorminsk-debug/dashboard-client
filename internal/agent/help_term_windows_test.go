//go:build windows

package agent

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

// Exercise the actual cmd/pipe path with explicit OEM Cyrillic output, rather
// than relying on the CI machine's locale or its installed network adapters.
func TestRunHelpCmdDecodesOEMOutput(t *testing.T) {
	script := "[Console]::OutputEncoding=[System.Text.Encoding]::GetEncoding(866);[Console]::Write('Настройка протокола IP для Windows')"
	var encoded []byte
	for _, c := range utf16.Encode([]rune(script)) {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], c)
		encoded = append(encoded, b[:]...)
	}
	command := "powershell.exe -NoLogo -NoProfile -EncodedCommand " + base64.StdEncoding.EncodeToString(encoded)
	out, done := runHelpCmd(command)
	if !done || strings.TrimSpace(out) != "Настройка протокола IP для Windows" {
		t.Fatalf("output=%q, done=%v", out, done)
	}
}
