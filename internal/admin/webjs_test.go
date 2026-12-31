package admin

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

// Подтверждение на телефоне по кругу (1.0.276): обёртка api рабочего места
// (remote.js) передавала дальше только 4 аргумента и теряла approveId —
// после «Разрешить» панель повторяла запрос без X-NM-Approve, сервер считал
// его новым и снова слал пуш «Подтвердите действие». Проверка без node:
// обёртка передаёт все аргументы, а повторы внутри api идут мимо обёртки.
func TestWebAPIRetryKeepsApproval(t *testing.T) {
	app, err := fs.ReadFile(webFS, "web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	rem, err := fs.ReadFile(webFS, "web/remote.js")
	if err != nil {
		t.Fatal(err)
	}
	a, r := string(app), string(rem)
	if !strings.Contains(r, "return apiOrig(method, url, body, timeoutMs, totpRetry, approveId);") {
		t.Fatal("remote.js: обёртка api должна передавать totpRetry и approveId")
	}
	if !strings.Contains(a, "const apiCore = api;") || !strings.Contains(a, "return apiCore(method, url, body, timeoutMs, true, data.approve);") {
		t.Fatal("app.js: повтор после разрешения телефона должен идти через apiCore с approveId")
	}
	i, j := strings.Index(a, "async function api("), strings.Index(a, "const apiCore = api;")
	if i < 0 || j < i {
		t.Fatal("app.js: не найдена функция api")
	}
	if body := a[i:j]; strings.Contains(body, "return api(") {
		t.Fatal("app.js: повтор внутри api через глобальное имя api попадёт в обёртку remote.js")
	}
}

// Заметки и ошибка опроса оборудования — с кнопкой «🤖 ИИ» (1.0.277), текст
// для Google — без имени хоста и адресов (aiHwText).
func TestWebHWNotesAIButton(t *testing.T) {
	b, err := fs.ReadFile(webFS, "web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	a := string(b)
	for _, want := range []string{
		"function aiHwText(",
		"${esc(n.text)} ${aiBtn(aiHwText(n.text, [x.host, x.serial, a.hostname, a.remoteAddr]))}",
		"data-hwnote-ok=", "function showHWNotesHidden(",
		"${esc(a.pollErr)} ${aiBtn(aiHwText(a.pollErr,",
		"${esc(n)} ${aiBtn(aiHwText(n, [r.host, r.address, h.name, h.address]))}",
	} {
		if !strings.Contains(a, want) {
			t.Errorf("app.js: нет %q", want)
		}
	}
}
