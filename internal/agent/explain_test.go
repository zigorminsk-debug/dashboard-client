package agent

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

type fakeTimeout struct{}

func (fakeTimeout) Error() string   { return "dial tcp 26.1.2.3:8766: i/o timeout" }
func (fakeTimeout) Timeout() bool   { return true }
func (fakeTimeout) Temporary() bool { return true }

// The reasons a new agent «does not appear in Zentrix CSL» are explained
// (1.0.17): closed port, wrong key, another certificate, http vs https.
func TestExplainSendError(t *testing.T) {
	rep := &report.Report{Hostname: "SRV-NEW", Partial: true}

	// closed port
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	c := &Config{Server: "https://" + addr, Key: "k"}
	c.DryRun()
	_, err := c.Send(rep)
	if code, hint := ExplainSendError(err, NormalizeServer(c.Server)); code != LinkUnreachable || !strings.Contains(hint, "порт") {
		t.Fatalf("closed port: %d %s", code, hint)
	}

	// wrong key: 403 from Zentrix CSL
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(`{"error":"неверный ключ агента"}`))
	}))
	defer srv.Close()
	c = &Config{Server: srv.URL, Key: "bad"}
	c.DryRun()
	_, err = c.Send(rep)
	if code, hint := ExplainSendError(err, srv.URL); code != LinkKey || !strings.Contains(hint, "config --key") {
		t.Fatalf("403: %d %s", code, hint)
	}
	if c.Fingerprint == "" {
		t.Fatal("trust on first use still fills the fingerprint in memory")
	}
	// 403 from a main agent of the network (relay.go): the hint names it
	relayErr := errors.New("сервер ответил 403: неверный ключ агента: главный агент принимает ключ своего клиента или общий ключ")
	if code, hint := ExplainSendError(relayErr, "https://10.146.100.15:8767"); code != LinkKey || !strings.Contains(hint, "отклонил главный агент 10.146.100.15") {
		t.Fatalf("relay 403: %d %s", code, hint)
	}

	// another server's certificate
	c = &Config{Server: srv.URL, Key: "k", Fingerprint: strings.Repeat("ab", 32)}
	_, err = c.Send(rep)
	if code, hint := ExplainSendError(err, srv.URL); code != LinkCert || !strings.Contains(hint, "переустановите") {
		t.Fatalf("certificate: %d %s", code, hint)
	}

	// http:// to the TLS port
	c = &Config{Server: strings.Replace(srv.URL, "https://", "http://", 1), Key: "k"}
	_, err = c.Send(rep)
	if code, hint := ExplainSendError(err, c.Server); code != LinkProtocol || !strings.Contains(hint, "https://") {
		t.Fatalf("http to https: %d %s (%v)", code, hint, err)
	}

	// no answer (VPN not connected / firewall)
	if code, hint := ExplainSendError(&net.OpError{Op: "dial", Net: "tcp", Err: fakeTimeout{}}, "https://26.1.2.3:8766"); code != LinkUnreachable || !strings.Contains(hint, "VPN") || !strings.Contains(hint, "брандмауэр") {
		t.Fatalf("timeout: %d %s", code, hint)
	}
	if code, _ := ExplainSendError(errors.New("не настроены адрес сервера и ключ"), ""); code != LinkNotSet {
		t.Fatal("not configured")
	}
	if code, _ := ExplainSendError(nil, ""); code != LinkOK {
		t.Fatal("ok")
	}
}

// The first report of a new agent is partial and takes no time.
func TestCollectLight(t *testing.T) {
	col := &Collector{}
	start := time.Now()
	r := col.CollectLight("SRV-NEW")
	if !r.Partial || r.Hostname != "SRV-NEW" || r.OS == "" || r.Events == nil {
		t.Fatalf("light report: %+v", r)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("light report took %v", d)
	}
}
