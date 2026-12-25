package admin

// Интеграция с Ideco (ideco.go): вход по документированному API, права,
// разделы из спецификации версии. Идеальный сервер эмулирует Ideco
// NGFW Novum (httptest.NewTLSServer — сертификат самоподписанный, как
// на реальном сервере).

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newIdecoStub(t *testing.T, pass string) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/web/auth/login":
			var m map[string]string
			if err := readJSON(r, &m); err != nil || m["password"] != pass {
				w.WriteHeader(401)
				return
			}
			// у Ideco cookie сессии задаётся на rest_path (панель шлёт "/")
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "ok", Path: "/"})
			w.WriteHeader(200)
		case "/web/whoami":
			if _, err := r.Cookie("session"); err != nil {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, `{"login":"admin","rights":["admin_write","admin_read"]}`)
		case "/openapi.yaml":
			if _, err := r.Cookie("session"); err != nil {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, "openapi: 3.1\npaths:\n  /content-filter/rules:\n    get:\n  /content-filter/rules/{id}:\n  /ips/rules:\n  /firewall/rules:\n  /users:\ninfo:\n  title: x\n")
		default:
			w.WriteHeader(404)
		}
	}))
}

func TestIdecoCheck(t *testing.T) {
	a := newTestApp(t)
	srv := newIdecoStub(t, "пароль")
	defer srv.Close()

	a.mu.Lock()
	a.data.Settings.IdecoURL = srv.URL
	a.data.Settings.IdecoUser = "admin"
	a.data.Settings.IdecoPass = "пароль"
	a.mu.Unlock()

	res := a.idecoCheck(srv.URL, "admin", "пароль")
	if !res.OK || res.User != "admin" {
		t.Fatalf("res: %+v", res)
	}
	if len(res.Rights) == 0 || !strings.Contains(strings.Join(res.Rights, ","), "admin_write") {
		t.Fatalf("права: %+v", res)
	}
	found := false
	for _, p := range res.Sections {
		if p == "/content-filter/rules" {
			found = true
		}
		if strings.Contains(p, "/users") { // посторонние разделы не тянутся
			t.Fatalf("лишний путь в выборке: %s из %v", p, res.Sections)
		}
	}
	if !found || len(res.Sections) < 3 {
		t.Fatalf("разделы: %v", res.Sections)
	}

	// неверный пароль — понятная ошибка, не паника
	res = a.idecoCheck(srv.URL, "admin", "неверно")
	if res.OK || !strings.Contains(res.Err, "401") || !strings.Contains(res.Err, "двухфакторн") {
		t.Fatalf("err: %+v", res)
	}

	// пустые настройки — подсказка
	w := httptest.NewRecorder()
	a.mu.Lock()
	a.data.Settings.IdecoURL, a.data.Settings.IdecoUser = "", ""
	a.mu.Unlock()
	a.apiIdecoCheck(w, httptest.NewRequest("POST", "/api/ideco/check", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "заполните") {
		t.Fatalf("без настроек: %d %s", w.Code, w.Body.String())
	}
}

func TestIdecoSpecPaths(t *testing.T) {
	spec := "paths:\n  /a:\n    get:\n  /content-filter/rules:\n    post:\n  /not-section:\n"
	got := idecoSpecPaths([]byte(spec))
	if len(got) != 1 || got[0] != "/content-filter/rules" {
		t.Fatalf("%v", got)
	}
}
