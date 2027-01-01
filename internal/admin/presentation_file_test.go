package admin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Скачанная презентация (1.0.307): один автономный HTML-файл — без ссылок на
// панель и внешние скрипты, с тем же обезличиванием, CSP по хешу своего кода
// и теми же вымышленными названиями, что и открытая в браузере.
func TestPresentationFile(t *testing.T) {
	now := time.Now()
	a := secTestApp(t, now)
	get := func(q string) (*httptest.ResponseRecorder, string) {
		w := httptest.NewRecorder()
		a.apiRouter(w, httptest.NewRequest("GET", "/api/presentation?days=30"+q, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body.String())
		}
		return w, w.Body.String()
	}
	dataOf := func(body string) presentation {
		t.Helper()
		m := regexp.MustCompile(`(?s)id="nm-pr-data">(.*?)</script>`).FindStringSubmatch(body)
		var p presentation
		if m == nil || json.Unmarshal([]byte(m[1]), &p) != nil {
			t.Fatal("нет данных презентации")
		}
		return p
	}
	_, page := get("")
	pp := dataOf(page)
	if pp.Seed == "" || pp.File {
		t.Fatalf("страница: seed=%q file=%v", pp.Seed, pp.File)
	}
	w, body := get("&seed=" + pp.Seed + "&download=1")
	cd := w.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="Zentrix-CSL-presentation-`+now.Format("2006-01-02")+`.html"`) || !strings.Contains(cd, "filename*=UTF-8''") {
		t.Fatalf("Content-Disposition: %q", cd)
	}
	// без встроенного кода (в нём запасные адреса для панели: P.logo / P.file)
	// и стилей: в комментариях упомянут адрес /api/presentation
	markup := regexp.MustCompile(`(?s)<script>.*?</script>|<style>.*?</style>`).ReplaceAllString(body, "")
	for _, bad := range []string{"Альфа", "Бета", "Гамма", "BETA-DC01", "45.155.205.10", "ivanov", "boss@alfa.by",
		`src="/`, `href="/`, "/api/", "/favicon.png", "/print.js", `"seed"`, "pr-save\" href"} {
		if i := strings.Index(markup, bad); i >= 0 {
			lo, hi := i-80, i+80
			if lo < 0 {
				lo = 0
			}
			if hi > len(markup) {
				hi = len(markup)
			}
			t.Errorf("в файле %q: …%s…", bad, markup[lo:hi])
		} else if !strings.Contains(bad, "/") && !strings.Contains(bad, `"`) && strings.Contains(body, bad) {
			t.Errorf("в файле %q", bad)
		}
	}
	checkLetterhead(t, "файл презентации", body)
	fp := dataOf(body)
	if !fp.File || !strings.HasPrefix(fp.Logo, "data:image/png;base64,") || fp.Seed != "" {
		t.Fatalf("данные файла: file=%v logo=%.30q seed=%q", fp.File, fp.Logo, fp.Seed)
	}
	// те же вымышленные названия, что в открытой презентации
	if len(pp.OrgRows) == 0 || len(fp.OrgRows) != len(pp.OrgRows) {
		t.Fatalf("строки клиентов: %d / %d", len(pp.OrgRows), len(fp.OrgRows))
	}
	pj, _ := json.Marshal(pp.OrgRows)
	fj, _ := json.Marshal(fp.OrgRows)
	if string(pj) != string(fj) {
		t.Fatalf("названия разошлись:\n%s\n%s", pj, fj)
	}
	// стили и код внутри; CSP разрешает ровно этот скрипт
	// переводы строк в файле — LF (на Windows-раннере исходники с CRLF)
	js, _ := webFS.ReadFile("web/present.js")
	css, _ := webFS.ReadFile("web/present.css")
	js, css = prNormalizeNL(js), prNormalizeNL(css)
	if !strings.Contains(body, "<script>"+string(js)+"</script>") || !strings.Contains(body, "<style>"+string(css)+"</style>") {
		t.Fatal("код или стили не встроены дословно")
	}
	sum := sha256.Sum256(js)
	if csp := html.UnescapeString(body); !strings.Contains(csp, `script-src 'sha256-`+base64.StdEncoding.EncodeToString(sum[:])+`'`) || !strings.Contains(csp, "default-src 'none'") {
		t.Fatal("нет CSP с хешем скрипта")
	}
	if n := strings.Count(body, "<script"); n != 2 || inlineHandler.MatchString(body) {
		t.Fatalf("скриптов %d (нужно 2: данные и код) или встроенные обработчики", n)
	}
	// новое зерно — новые названия (каждая выгрузка обезличена заново)
	_, other := get("&download=1")
	if oj, _ := json.Marshal(dataOf(other).OrgRows); string(oj) == string(fj) && len(fp.OrgRows) > 1 {
		t.Log("совпали названия при новом зерне (возможно, но маловероятно)")
	}
}

// Сборка на Windows-раннере: файлы из репозитория с CRLF. Хеш в CSP должен
// совпадать с тем, что посчитает браузер (после замены CRLF на LF), иначе
// код блокируется и скачанный файл показывает чёрный экран (1.0.307).
func TestPresentationFileCRLF(t *testing.T) {
	orig := presentFileRead
	defer func() { presentFileRead = orig }()
	presentFileRead = func(name string) ([]byte, error) {
		b, err := orig(name)
		return []byte(strings.ReplaceAll(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n", "\r\n")), err
	}
	a := secTestApp(t, time.Now())
	w := httptest.NewRecorder()
	a.apiRouter(w, httptest.NewRequest("GET", "/api/presentation?days=30&download=1", nil))
	body := w.Body.String()
	if w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	m := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("нет встроенного скрипта")
	}
	// как браузер: CRLF и CR → LF, затем SHA-256 текста скрипта
	code := strings.ReplaceAll(strings.ReplaceAll(m[1], "\r\n", "\n"), "\r", "\n")
	sum := sha256.Sum256([]byte(code))
	if !strings.Contains(html.UnescapeString(body), `script-src 'sha256-`+base64.StdEncoding.EncodeToString(sum[:])+`'`) {
		t.Fatal("хеш в CSP не совпадёт с хешем, который посчитает браузер")
	}
	if strings.Contains(body, "\r") {
		t.Fatal("в файле остались CR")
	}
}
