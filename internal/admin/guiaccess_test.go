package admin

// Доступ к панели с других машин (1.0.187): настройка «Панель доступна с
// других компьютеров» (guiNetwork) — GUI слушает 0.0.0.0, а токен в query
// авторизует запрос с любого Host (ссылка из трея, расширение Zentrix CSL ИИ).
// Без токена работает только 127.0.0.1/localhost — защита от DNS-rebinding.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func guiDo(h http.Handler, method, url string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, url, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestGUIRemoteTokenAccess(t *testing.T) {
	a := newTestApp(t)
	a.opt.Dev = false
	tok := a.Settings().GUIToken
	h := a.guiHandler()

	// чужой Host без токена — защита от DNS-rebinding (как раньше)
	if w := guiDo(h, "GET", "http://26.25.51.117:8765/", nil); w.Code != http.StatusForbidden {
		t.Fatalf("без токена: %d", w.Code)
	}
	// неверный токен с чужого Host — не пускает
	if w := guiDo(h, "GET", "http://26.25.51.117:8765/?t=wrong", nil); w.Code != http.StatusForbidden {
		t.Fatalf("неверный токен: %d", w.Code)
	}
	// ping расширения с чужого Host с токеном — работает
	if w := guiDo(h, "GET", "http://26.25.51.117:8765/api/ai/ping?t="+tok, nil); w.Code != http.StatusOK {
		t.Fatalf("ping: %d %s", w.Code, w.Body.String())
	}
	// ссылка из трея с чужого Host — cookie + редирект
	w := guiDo(h, "GET", "http://26.25.51.117:8765/?t="+tok, nil)
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "/") {
		t.Fatalf("ссылка: %d %q", w.Code, w.Header().Get("Location"))
	}
	if len(w.Result().Cookies()) == 0 {
		t.Fatal("cookie не выставлена")
	}
	// POST в AI-канал с чужого Host требует X-ZentrixCSL (как с localhost)
	if w := guiDo(h, "POST", "http://26.25.51.117:8765/api/ai/result?t="+tok, nil); w.Code != http.StatusForbidden {
		t.Fatalf("POST без X-ZentrixCSL: %d", w.Code)
	}
	// локальный доступ без токена не сломан
	if w := guiDo(h, "GET", "http://127.0.0.1:8765/", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("loopback без cookie: %d", w.Code)
	}
	w = guiDo(h, "GET", "http://127.0.0.1:8765/", map[string]string{"Cookie": "nm_token=" + tok})
	if w.Code != http.StatusOK {
		t.Fatalf("loopback с cookie: %d", w.Code)
	}
}
