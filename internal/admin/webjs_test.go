package admin

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Регрессионная защита интерфейса: каждый web/*.js должен проходить node
// --check. В 1.0.53–1.0.55 семь файлов ушли в релиз с синтаксической ошибкой
// (setView( без закрывающей скобки): вкладки «Узлы и состояние», «Устройства»,
// «Безопасность», «Программы», «Исключения», «Сроки», «Дежурства», «Руководство»
// не открывались вовсе. node --check при тех правках не запускался.
// Без node в системе (CI Windows) тест пропускается.
func TestWebJSSyntax(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node недоступен — синтаксис web/*.js не проверялся")
	}
	entries, err := fs.ReadDir(webFS, "web")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".js" {
			continue
		}
		b, err := fs.ReadFile(webFS, "web/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(tmp, e.Name())
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(node, "--check", p).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", e.Name(), err, out)
		}
	}
}
