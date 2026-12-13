package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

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
