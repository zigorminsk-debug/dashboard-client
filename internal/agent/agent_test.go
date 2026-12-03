package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestNormalizeServer(t *testing.T) {
	for in, want := range map[string]string{
		"26.1.2.3":             "https://26.1.2.3:8766",
		"26.1.2.3:9000":        "https://26.1.2.3:9000",
		"http://host.example/": "http://host.example:8766",
		"https://1.2.3.4:8766": "https://1.2.3.4:8766",
		"":                     "",
	} {
		if got := NormalizeServer(in); got != want {
			t.Errorf("NormalizeServer(%q) = %q, want %q", in, got, want)
		}
	}
}

// Pentest A-27: a redirect to another scheme or host is not followed, so the
// agent key in the Authorization header never goes there.
func TestAgentRefusesForeignRedirect(t *testing.T) {
	got := make(chan string, 4)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("Authorization")
		w.Write([]byte(`{"ok":true}`))
	}))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/report" {
			http.Redirect(w, r, plain.URL+"/api/v1/report", http.StatusTemporaryRedirect)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer tlsSrv.Close()
	sum := sha256.Sum256(tlsSrv.Certificate().Raw)
	c := &Config{Server: tlsSrv.URL, Key: "secret-key", Fingerprint: hex.EncodeToString(sum[:]), dryRun: true}
	if _, err := c.Send(&report.Report{Hostname: "PC"}); err == nil || !strings.Contains(err.Error(), "перенаправил") {
		t.Fatalf("err = %v", err)
	}
	select {
	case h := <-got:
		t.Fatalf("the plain server was contacted (Authorization %q)", h)
	default:
	}
}
