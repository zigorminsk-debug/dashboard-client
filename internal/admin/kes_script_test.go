package admin

// TestKESExclusionsScriptInSync: копия скрипта исключений антивируса в панели
// (kes_script.go) идентична файлу релиза installer/kes-exclusions.ps1.
import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKESExclusionsScriptInSync(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "installer", "kes-exclusions.ps1"))
	if err != nil {
		t.Fatalf("installer/kes-exclusions.ps1: %v", err)
	}
	norm := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
	if norm(string(b)) != norm(kesExclusionsScript) {
		t.Fatal("installer/kes-exclusions.ps1 и kesExclusionsScript (kes_script.go) разошлись — перегенерируйте копию из файла")
	}
	if strings.ContainsRune(kesExclusionsScript, '\r') {
		t.Fatal("в копии скрипта CR — перегенерируйте из файла (в .gitattributes он только с LF)")
	}
	if !strings.Contains(kesExclusionsScript, "avp.com") || strings.Contains(kesExclusionsScript, "`") {
		t.Fatal("в копии скрипта нет avp.com или есть обратные кавычки (сломают Go-строку)")
	}
}
