package admin

import (
	"io/fs"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Audit A-03: every page of the interface (the program itself, the browser
// login of workstations, the printable reports) is served with a
// Content-Security-Policy that allows scripts only from the program's own
// files — and the files have no inline handlers that this policy would block.
func TestContentSecurityPolicy(t *testing.T) {
	a := newTestApp(t)
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа", Hosts: []*Host{{ID: "h1", Name: "srv"}}}}
	h := a.guiHandler()
	month := time.Now().Format("2006-01")
	for _, p := range []string{"/", "/app.js", "/print.js", "/api/state", "/api/report?client=c1&month=" + month, "/api/isp/report?client=c1&days=30", "/api/modernize/report?client=c1", "/api/inventory/report?client=c1"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		csp := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self';") || strings.Contains(csp, "unsafe-eval") || !strings.Contains(csp, "object-src 'none'") ||
			!strings.HasSuffix(csp, "frame-ancestors 'self'") {
			t.Errorf("%s: CSP %q", p, csp)
		}
		if w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
		body := w.Body.String()
		if strings.HasPrefix(p, "/api/") && strings.Contains(p, "report") {
			if !strings.Contains(body, `<script src="/print.js"></script>`) || inlineHandler.MatchString(body) || strings.Contains(body, "<script>") {
				t.Errorf("%s: the report must use /print.js, not inline code", p)
			}
		}
	}
	// the workstations' port: no frames at all
	a.data.Settings.RemoteAllow = true
	w := httptest.NewRecorder()
	a.remoteHandler().ServeHTTP(w, httptest.NewRequest("GET", "/login", nil))
	if csp := w.Header().Get("Content-Security-Policy"); !strings.HasSuffix(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "form-action 'self'") {
		t.Errorf("remote login: CSP %q", csp)
	}
}

var inlineHandler = regexp.MustCompile(`(?i)<[^>]+\son[a-z]+\s*=|javascript:`)

// TestNoInlineScripts guards the files of the interface: an onclick="…" in a
// template or an inline <script> would silently stop working under the CSP.
func TestNoInlineScripts(t *testing.T) {
	attr := regexp.MustCompile(`(?i)\son[a-z]+\s*=\s*["'\x60$]`)
	bad := regexp.MustCompile(`\beval\(|new Function\(|setTimeout\(\s*['"\x60]|setInterval\(\s*['"\x60]|javascript:|<script>`)
	err := fs.WalkDir(webFS, "web", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := fs.ReadFile(webFS, p)
		for i, line := range strings.Split(string(b), "\n") {
			if attr.MatchString(line) || bad.MatchString(line) {
				t.Errorf("%s:%d: inline code is blocked by the CSP: %s", p, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, tmpl := range map[string]string{"monthly": reportTmpl.Tree.Root.String(),
		"analytics": anReportTmpl.Tree.Root.String(), "equipment": anEquipTmpl.Tree.Root.String(), "room letter": anLetterTmpl.Tree.Root.String()} {
		if attr.MatchString(tmpl) || strings.Contains(tmpl, "<script>") {
			t.Errorf("%s report template has inline code", name)
		}
	}
}
