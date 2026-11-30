package agent

import (
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// The «Что мониторить» choice of the installer goes with every report.
func TestSendInitChecks(t *testing.T) {
	var got *report.InitChecks
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var rep report.Report
		json.NewDecoder(zr).Decode(&rep)
		got = rep.InitChecks
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	c := &Config{Server: srv.URL, Key: "k", InitChecks: &report.InitChecks{At: 7, Off: []string{"isp"}, SvcOff: []string{"rt_client"}}}
	c.DryRun()
	if _, err := c.Send(&report.Report{Hostname: "SRV"}); err != nil {
		t.Fatal(err)
	}
	if got == nil || got.At != 7 || len(got.Off) != 1 || got.Off[0] != "isp" || got.SvcOff[0] != "rt_client" {
		t.Fatalf("initChecks in the report: %+v", got)
	}
}
