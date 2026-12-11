package agent

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"
)

// -EncodedCommand раздувает скрипт в 8/3 раза (UTF-16LE → base64);
// тяжёлый скрипт сбора (~15 тыс. символов) даёт ~40 тыс. и не влезает
// в командную строку Windows (32767) — тогда скрипт идёт во временный
// .ps1 через -File.
func TestPSRunFileFallback(t *testing.T) {
	// короткий скрипт — обычный -EncodedCommand
	if psUseFile(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "Get-Date") {
		t.Fatal("a short script must use -EncodedCommand")
	}
	// тяжёлый скрипт (как psScript, ~15 тыс.) — только -File
	long := strings.Repeat("x", 15072)
	if !psUseFile(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, long) {
		t.Fatal("15k chars must fall back to -File")
	}
	// граница: 12239 символов ещё влезает (32767 ровно), 12250 — нет
	exe := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	if !psUseFile(exe, strings.Repeat("x", 12250)) {
		t.Fatal("12250 must not fit")
	}
	if psUseFile(exe, strings.Repeat("x", 12239)) {
		t.Fatal("12239 fits exactly")
	}
	// путь с пробелами (кавычки +2) — граница сдвигается, но не ломается
	if !psUseFile(`C:\Program Files\PowerShell\7\pwsh.exe`, strings.Repeat("x", 12250)) {
		t.Fatal("quoted path must not fit")
	}
}

func TestPSEncodedAndFile(t *testing.T) {
	const s = "Остановлены: Veeam"
	// -EncodedCommand: base64(UTF-16LE)
	u := utf16.Encode([]rune(s))
	raw := make([]byte, len(u)*2)
	for i, v := range u {
		raw[i*2], raw[i*2+1] = byte(v), byte(v>>8)
	}
	if got := psEncoded(s); got != base64.StdEncoding.EncodeToString(raw) {
		t.Fatalf("psEncoded: %q", got)
	}
	// .ps1: BOM UTF-16LE + те же байты — так PowerShell 2.0–5.1 читает
	// кириллицу независимо от кодовой страницы системы
	b := psFile(s)
	if len(b) != 2+len(raw) || b[0] != 0xFF || b[1] != 0xFE {
		t.Fatalf("psFile header: % x", b[:2])
	}
	for i := range raw {
		if b[2+i] != raw[i] {
			t.Fatalf("psFile body at %d", i)
		}
	}
	// круговой обход: из .ps1 обратно к строке
	if got := string(utf16.Decode([]uint16{uint16(b[2]) | uint16(b[3])<<8, uint16(b[4]) | uint16(b[5])<<8})); got != "Ос" {
		t.Fatalf("roundtrip: %q", got)
	}
}
