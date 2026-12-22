package agent

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

// -EncodedCommand раздувает скрипт в 8/3 раза (UTF-16LE → base64);
// тяжёлый скрипт сбора (~15 тыс. символов) даёт ~40 тыс. и не влезает
// в командную строку Windows (32767) — тогда скрипт передаётся по stdin
// («-Command -»). Раньше он шёл во временный nm-ps-*.ps1 через -File:
// антивирусы (Kaspersky) помечали файл как вредоносный скрипт.
func TestPSRunFileFallback(t *testing.T) {
	// короткий скрипт — обычный -EncodedCommand
	if psStdinBig(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "Get-Date") {
		t.Fatal("a short script must use -EncodedCommand")
	}
	// тяжёлый скрипт (как psScript, ~15 тыс.) — только stdin
	long := strings.Repeat("x", 15072)
	if !psStdinBig(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, long) {
		t.Fatal("15k chars must fall back to stdin")
	}
	// граница: 12239 символов ещё влезает (32767 ровно), 12250 — нет
	exe := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	if !psStdinBig(exe, strings.Repeat("x", 12250)) {
		t.Fatal("12250 must not fit")
	}
	if psStdinBig(exe, strings.Repeat("x", 12239)) {
		t.Fatal("12239 fits exactly")
	}
	// путь с пробелами (кавычки +2) — граница сдвигается, но не ломается
	if !psStdinBig(`C:\Program Files\PowerShell\7\pwsh.exe`, strings.Repeat("x", 12250)) {
		t.Fatal("quoted path must not fit")
	}
}

func TestPSEncoded(t *testing.T) {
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
}

// psStdin: только ASCII (base64 чанками в here-строке), декодирование
// возвращает исходный скрипт с кириллицей и переносами строк.
func TestPSStdin(t *testing.T) {
	const s = "$os = Get-CimInstance Win32_OperatingSystem\n# комментарий с кириллицей: Остановлены: Veeam\nO 'OS' @{caption=$os.Caption}\n"
	b := string(psStdin(s))
	for i := 0; i < len(b); i++ {
		if b[i] > 127 {
			t.Fatalf("stdin не ASCII на %d: %q", i, b[i:i+8])
		}
	}
	if !strings.HasPrefix(b, "$b = @'\n") || !strings.HasSuffix(b, "\n") || !strings.Contains(b, "'@\nIEX ") {
		t.Fatalf("структура here-строки: %q", b[:minInt(len(b), 120)])
	}
	// извлекаем base64 между @' … '@ и декодируем
	re := regexp.MustCompile(`(?s)\$b = @'\n(.*?)\n'@\n`)
	m := re.FindStringSubmatch(b)
	if m == nil {
		t.Fatal("here-строка не найдена")
	}
	enc := strings.NewReplacer("\n", "", "\r", "", " ", "").Replace(m[1])
	got, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	if string(got) != s {
		t.Fatalf("roundtrip: %q", got)
	}
	// строки-чанки не длиннее 4000: предел длины строки PowerShell
	for _, ln := range strings.Split(b, "\n") {
		if len(ln) > 4000 {
			t.Fatalf("строка чанка %d байт", len(ln))
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
