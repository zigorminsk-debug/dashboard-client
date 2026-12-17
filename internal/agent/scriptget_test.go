package agent

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// TestCleanScriptArg — флаги из старых отчётов отрезаются: агент получает
// абсолютный путь, иначе отказ «нужен полный путь к скрипту».
func TestCleanScriptArg(t *testing.T) {
	cases := map[string]string{
		`/d C:\WINDOWS\system32\task.cmd`: `C:\WINDOWS\system32\task.cmd`,
		`/c /d D:\x.bat`:                  `D:\x.bat`,
		`C:\My Scripts\a.ps1`:             `C:\My Scripts\a.ps1`,
		`\\srv\share\a.ps1`:               `\\srv\share\a.ps1`,
		"":                                 "",
	}
	for in, want := range cases {
		if got := cleanScriptArg(in); got != want {
			t.Errorf("cleanScriptArg(%q) = %q, ждали %q", in, got, want)
		}
	}
}

// TestScriptGet — script-get читает только скрипты по полному пути (та же
// философия «фиксированный набор», что у остальных команд).
func TestScriptGet(t *testing.T) {
	dir := t.TempDir()
	ps1 := filepath.Join(dir, "task.ps1")
	if err := os.WriteFile(ps1, []byte("Write-Host hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	txt := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(txt, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := scriptGet(ps1)
	if err != nil || out != "Write-Host hi" {
		t.Fatalf("scriptGet: %q %v", out, err)
	}
	if _, err := scriptGet(txt); err == nil {
		t.Fatal(".txt должен быть отклонён")
	}
	if _, err := scriptGet("relative.ps1"); err == nil {
		t.Fatal("относительный путь должен быть отклонён")
	}
	if _, err := scriptGet(""); err == nil {
		t.Fatal("пустой путь должен быть отклонён")
	}
	if _, err := scriptGet(filepath.Join(dir, "nope.ps1")); err == nil {
		t.Fatal("отсутствующий файл должен дать ошибку")
	}
}

// TestExecuteScriptGetLimit — вывод script-get не режется на 4000 символов.
func TestExecuteScriptGetLimit(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.ps1")
	if err := os.WriteFile(big, []byte(strings.Repeat("A", 8000)), 0o600); err != nil {
		t.Fatal(err)
	}
	res := Execute(report.Command{Action: "script-get", Arg: big}, nil)
	if len(res.Output) < 8000 {
		t.Fatalf("вывод обрезан: %d байт (ok=%v)", len(res.Output), res.OK)
	}
}

// TestPsdiagSummarize — из текстов 4104 извлекаются пути скриптов; без
// путей — начало самого свежего текста.
func TestPsdiagSummarize(t *testing.T) {
	in := "Get-Content\nC:\\Temp\\evil.ps1 | iex\nещё C:\\Temp\\evil.ps1\nD:/b/run.bat"
	got := psdiagSummarize(in)
	if !strings.Contains(got, "C:\\Temp\\evil.ps1") || !strings.Contains(got, "D:/b/run.bat") {
		t.Fatalf("пути не извлечены: %q", got)
	}
	if strings.Count(got, "C:\\Temp\\evil.ps1") != 1 {
		t.Fatalf("дубликат не снят: %q", got)
	}
	if got2 := psdiagSummarize("просто текст\nвторая строка"); got2 != "просто текст" {
		t.Fatalf("фолбэк: %q", got2)
	}
}

// TestPsdiagDecode — вывод psdiag приходит в base64 от UTF-8 (PowerShell в
// OEM-кодировке ломал кириллицу в «◆»): строки разбираются обратно, чужой
// текст и мусорный base64 остаются как есть.
func TestPsdiagDecode(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	in := b64("Запуск C:\\Temp\\evil.ps1 | iex") + "\r\n" +
		b64("ScriptBlock ID: 12345") + "\r\n" +
		"просто текст\r\n\r\n"
	got := psdiagDecode([]byte(in))
	want := "Запуск C:\\Temp\\evil.ps1 | iex\nScriptBlock ID: 12345\nпросто текст"
	if got != want {
		t.Fatalf("decode: %q", got)
	}
	if !strings.Contains(psdiagSummarize(got), "C:\\Temp\\evil.ps1") {
		t.Fatalf("путь не извлечён: %q", psdiagSummarize(got))
	}
	// base64 от не-UTF-8 байтов не принимается — строка остаётся как есть
	junk := base64.StdEncoding.EncodeToString([]byte{0xc6, 0x66})
	if got := psdiagDecode([]byte(junk + "\r\n")); got != junk {
		t.Fatalf("мусорный base64: %q", got)
	}
	// строка с не-UTF-8 байтами (OEM-мусор) отбрасывается целиком
	if got := psdiagDecode([]byte("текст\x80мусор\r\n")); got != "" {
		t.Fatalf("мусорная строка не отброшена: %q", got)
	}
}

// TestAvDiagAssemble — строки разбора Defender («dd.MM HH:mm · …») проходят
// как есть, «Расположение скрипта» собирается из путей 4104, а тексты 4104
// идут в ответ все (с меткой времени, до avdiagTextMax знаков каждый).
func TestAvDiagAssemble(t *testing.T) {
	in := "13.12 14:05 · Trojan:PowerShell/X · процесс: powershell.exe · ресурс: amsi:\\Device\\x · статус: в карантине · вылечена: да · выполнялась: нет\n" +
		"Command begin\nC:\\Temp\\evil.ps1 Invoke-Expression"
	got := avdiagAssemble(in)
	if !strings.Contains(got, "статус: в карантине") {
		t.Fatalf("строка разбора потеряна: %q", got)
	}
	if !strings.Contains(got, "Расположение скрипта: C:\\Temp\\evil.ps1") {
		t.Fatalf("скрипт из 4104 не собран: %q", got)
	}
	got2 := avdiagAssemble("13.12 14:05 · Trojan:X · процесс: p · статус: удалена · вылечена: да · выполнялась: нет\nпросто текст\nвторая строка")
	if !strings.Contains(got2, "Текст скрипта (4104): просто текст") || !strings.Contains(got2, "Текст скрипта (4104): вторая строка") {
		t.Fatalf("оба текста 4104 должны попасть в ответ: %q", got2)
	}
	// метка времени 4104 («dd.MM HH:mm | …») — это текст, а не строка разбора
	// (разделитель « | » не совпадает с avdiagDetRe, который ждёт « · »)
	got3 := avdiagAssemble("17.12 14:02 | $since = (Get-Date).AddHours(-48)")
	if !strings.Contains(got3, "Текст скрипта (4104): 17.12 14:02 | $since") {
		t.Fatalf("метка времени 4104 потеряна: %q", got3)
	}
	// каждый текст обрезается на avdiagTextMax (2000 знаков + «…»)
	got4 := avdiagAssemble("17.12 14:02 | " + strings.Repeat("ж", 2500))
	last := got4[strings.LastIndex(got4, "\n")+1:]
	if n := utf8.RuneCountInString(strings.TrimPrefix(last, "Текст скрипта (4104): ")); n != avdiagTextMax+1 {
		t.Fatalf("лимит одного текста: %d знаков", n)
	}
	// все тексты идут в ответ, суммарный бюджет обрезает хвост маркером
	var many []string
	for i := 0; i < 8; i++ {
		many = append(many, fmt.Sprintf("T%d-%s", i, strings.Repeat("x", 1900)))
	}
	got5 := avdiagAssemble(strings.Join(many, "\n"))
	if !strings.Contains(got5, "Текст скрипта (4104): T0-") || strings.Contains(got5, "T7-") ||
		!strings.Contains(got5, "тексты 4104 обрезаны") {
		t.Fatalf("бюджет текстов: T0=%v T7=%v маркер=%v",
			strings.Contains(got5, "Текст скрипта (4104): T0-"),
			strings.Contains(got5, "T7-"),
			strings.Contains(got5, "тексты 4104 обрезаны"))
	}
}
