package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.0.10", "1.0.9", true},
		{"v1.0.2", "1.0.1", true},
		{"1.0.1", "1.0.1", false},
		{"1.0.1", "1.0.2", false},
		{"1.1.0", "1.0.99", true},
		{"1.0.5", "0.0.0-dev", true},
		{"1.0.5", "1.0.5-dev", false},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestErrorsAreShort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "" {
			t.Errorf("download must not send the GitHub API Accept header, got %q", r.Header.Get("Accept"))
		}
		hj, _ := w.(http.Hijacker)
		c, _, _ := hj.Hijack()
		c.Close() // connection dropped: EOF
	}))
	defer srv.Close()
	long := srv.URL + "/asset?sig=" + strings.Repeat("x", 500)
	_, err := get(context.Background(), long)
	if err == nil || strings.Contains(err.Error(), "sig=") || len(err.Error()) > 200 {
		t.Fatalf("error must be short and without the signed URL: %v", err)
	}
	if !strings.Contains(err.Error(), "нет связи с GitHub") {
		t.Fatalf("unexpected error text: %v", err)
	}
}

// A test build of a branch (1.0.<last release>.<run>) must update to the
// next real release and must not be offered the release it is based on.
func TestBranchBuildVersions(t *testing.T) {
	if !Newer("1.0.4", "1.0.3.57") {
		t.Error("release 1.0.4 must be newer than test build 1.0.3.57")
	}
	if Newer("1.0.3", "1.0.3.57") {
		t.Error("1.0.3 must not replace test build 1.0.3.57")
	}
}

func TestVersionedAssets(t *testing.T) {
	if VersionedName("NetMonitor-Setup.exe", "1.0.13") != "NetMonitor-Setup-1.0.13.exe" || VersionedName("SHA256SUMS.txt", "1.0.13") != "SHA256SUMS.txt" {
		t.Fatal("VersionedName")
	}
	r := &Release{Tag: "v1.0.13", Assets: []Asset{{Name: "NetMonitorAgent.exe"}, {Name: "NetMonitorAgent-1.0.13.exe"}, {Name: "NetMonitor.exe"}}}
	if a := r.Asset("NetMonitorAgent.exe"); a == nil || a.Name != "NetMonitorAgent-1.0.13.exe" {
		t.Fatalf("versioned name first: %+v", a)
	}
	if a := r.Asset("NetMonitor.exe"); a == nil || a.Name != "NetMonitor.exe" {
		t.Fatalf("fallback to the plain name: %+v", a)
	}
	if r.Asset("NetMonitor-Setup.exe") != nil {
		t.Fatal("missing asset")
	}
}
