package admin

import (
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"net/http/httptest"
	"regexp"
	"testing"
)

// index.html отдаётся с версией в query у /app.js: по ней вкладка панели
// понимает, что её код устарел, и просит Ctrl+F5 (иначе «О программе»
// показывает версию сервера, и вкладка со старым кодом неотличима).
func TestIndexHasUIBuildTag(t *testing.T) {
	a := newTestApp(t)
	h := a.guiHandler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 {
		t.Fatalf("/: %d", w.Code)
	}
	body := w.Body.String()
	re := regexp.MustCompile(`<script src="/app\.js\?v=([^"]+)"></script>`)
	m := re.FindStringSubmatch(body)
	if m == nil {
		tail := body
		if len(tail) > 400 {
			tail = tail[len(tail)-400:]
		}
		t.Fatalf("в index.html нет /app.js?v=…: %s", tail)
	}
	if m[1] != version.Version {
		t.Fatalf("версия в теге %q != version.Version %q", m[1], version.Version)
	}
	// остальные файлы — как раньше, без вмешательства
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, httptest.NewRequest("GET", "/app.css", nil))
	if w2.Code != 200 || w2.Body.Len() == 0 {
		t.Fatalf("/app.css: %d", w2.Code)
	}
}
