package kes

// Копия скрипта в панели и exe-обёртке должна совпадать с файлом релиза,
// и скрипт обязан разбираться Windows PowerShell 5.1 (без синтаксиса
// PowerShell 7: тернарный оператор « ? :», цепочки && и || в конвейере).
import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScriptInSync(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "installer", "kes-exclusions.ps1"))
	if err != nil {
		t.Fatalf("installer/kes-exclusions.ps1: %v", err)
	}
	norm := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
	if norm(string(b)) != norm(Script) {
		t.Fatal("installer/kes-exclusions.ps1 и kes.Script разошлись — перегенерируйте копию из файла")
	}
	if strings.ContainsRune(Script, '\r') {
		t.Fatal("в копии скрипта CR — перегенерируйте из файла (.gitattributes держит LF)")
	}
	if !strings.Contains(Script, "avp.com") {
		t.Fatal("в копии скрипта нет avp.com — не та версия")
	}
}

func TestScriptPowerShell51(t *testing.T) {
	// Ошибки разбора из скрина (1.0.260): тернарный оператор «? :» есть
	// только в PowerShell 7; в Windows PowerShell 5.1 он ломает весь файл.
	for _, bad := range []string{" ? ", "&&", "||"} {
		if strings.Contains(Script, bad) {
			t.Fatalf("скрипт содержит %q — в Windows PowerShell 5.1 это ошибка разбора", bad)
		}
	}
	if !strings.HasPrefix(Script, "#") {
		t.Fatal("скрипт должен начинаться с комментария (BOM добавляется при записи во временный файл)")
	}
}
