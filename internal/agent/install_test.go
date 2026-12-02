package agent

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

type fakeOps struct {
	mu      sync.Mutex
	calls   []string
	cmdline string
	cred    report.Credential
	failRun error
	block   chan struct{}
}

func (f *fakeOps) note(s string) { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }
func (f *fakeOps) connect(t string, c report.Credential) error {
	f.mu.Lock()
	f.cred = c
	f.mu.Unlock()
	f.note("connect " + t)
	return nil
}
func (f *fakeOps) copyFile(l, t string) error { f.note("copy " + t); return nil }
func (f *fakeOps) run(ctx context.Context, t string, c report.Credential, cmd string, started func()) error {
	f.mu.Lock()
	f.cmdline = cmd
	f.mu.Unlock()
	started()
	if f.block != nil {
		<-f.block
	}
	f.note("run " + t)
	return f.failRun
}
func (f *fakeOps) remove(t string)     { f.note("remove " + t) }
func (f *fakeOps) disconnect(t string) { f.note("disconnect " + t) }

func waitStage(t *testing.T, in *installer, id string, want ...string) report.InstallState {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r := &report.Report{}
		in.attach(r)
		for _, s := range r.Installs {
			if s.ID == id {
				for _, w := range want {
					if s.Stage == w {
						return s
					}
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("stage %v not reached", want)
	return report.InstallState{}
}

func installCmd(id, target string, cred *report.Credential) report.Command {
	return report.Command{ID: "c-" + id, Action: "install-agent", Arg: `{"id":"` + id + `","target":"` + target + `"}`, Cred: cred}
}

func TestInstallerRuns(t *testing.T) {
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)
	ops := &fakeOps{}
	in := &installer{jobs: map[string]*report.InstallState{}, ops: ops,
		setup: func(context.Context) (string, error) { return "/tmp/setup.exe", nil }, localIP: func(string) string { return "192.168.0.9" }}
	ri := relayInfo{port: 8767, fp: "ab:12", key: "k1"}
	secret := "S3cr3t-pass"
	res := in.start(installCmd("i1", "127.0.0.1", &report.Credential{User: `CORP\admin`, Password: secret}), ri)
	if !res.OK {
		t.Fatalf("start: %+v", res)
	}
	st := waitStage(t, in, "i1", "installed", "error")
	if st.Stage != "installed" {
		t.Fatalf("result: %+v", st)
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if ops.cred.Password != secret {
		t.Fatal("login not passed to the operations")
	}
	want := []string{"connect 127.0.0.1", "copy 127.0.0.1", "run 127.0.0.1", "remove 127.0.0.1", "disconnect 127.0.0.1"}
	if strings.Join(ops.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls: %v", ops.calls)
	}
	for _, s := range []string{`"C:\Windows\Temp\NetMonitorAgent-Setup.exe"`, "/VERYSILENT", "/SERVER=https://192.168.0.9:8767", "/KEY=k1", "/FP=ab:12"} {
		if !strings.Contains(ops.cmdline, s) {
			t.Fatalf("command line %q lacks %q", ops.cmdline, s)
		}
	}
	if strings.Contains(ops.cmdline, secret) || strings.Contains(logBuf.String(), secret) || strings.Contains(res.Output, secret) {
		t.Fatal("password leaked into the command line, the log or the result")
	}
}

func TestInstallerValidation(t *testing.T) {
	in := &installer{jobs: map[string]*report.InstallState{}, ops: &fakeOps{},
		setup: func(context.Context) (string, error) { return "x", nil }, localIP: func(string) string { return "192.168.0.9" }}
	ri := relayInfo{port: 8767, fp: "ab", key: "k1"}
	cred := &report.Credential{User: "a", Password: "b"}
	cases := []struct {
		c  report.Command
		ri relayInfo
	}{
		{installCmd("v1", `1.2.3.4\..\x`, cred), ri},
		{installCmd("v2", "pc'; calc", cred), ri},
		{installCmd("v3", "1.2.3.4", nil), ri},
		{installCmd("v4", "1.2.3.4", &report.Credential{User: "a", Password: "b\r\nc"}), ri},
		{installCmd("v5", "1.2.3.4", cred), relayInfo{key: "k1"}},            // not a main agent
		{installCmd("v6", "1.2.3.4", cred), relayInfo{port: 8767, fp: "ab"}}, // no key
		{installCmd("v7", "1.2.3.4", cred), relayInfo{port: 8767, fp: "ab", key: `k" /DIR=x`}},
		{report.Command{ID: "x", Action: "install-agent", Arg: "garbage", Cred: cred}, ri},
	}
	for i, c := range cases {
		if res := in.start(c.c, c.ri); res.OK {
			t.Errorf("case %d accepted: %+v", i, res)
		}
	}
}

func TestInstallerErrorsAndLimit(t *testing.T) {
	ops := &fakeOps{failRun: errors.New("Сервер RPC недоступен. (Исключение из HRESULT: 0x800706BA)"), block: make(chan struct{})}
	in := &installer{jobs: map[string]*report.InstallState{}, ops: ops,
		setup: func(context.Context) (string, error) { return "x", nil }, localIP: func(string) string { return "192.168.0.9" }}
	ri := relayInfo{port: 8767, fp: "ab", key: "k1"}
	cred := &report.Credential{User: "a", Password: "b"}
	for _, id := range []string{"e1", "e2", "e3"} {
		if res := in.start(installCmd(id, "127.0.0.1", cred), ri); !res.OK {
			t.Fatalf("start %s: %+v", id, res)
		}
		waitStage(t, in, id, "wait")
	}
	if res := in.start(installCmd("e4", "127.0.0.1", cred), ri); res.OK {
		t.Fatal("more than 3 installations at a time")
	}
	close(ops.block)
	st := waitStage(t, in, "e1", "error")
	if !strings.Contains(st.Error, "WMI") || !strings.Contains(st.Hint, "netsh advfirewall") {
		t.Fatalf("explanation: %+v", st)
	}
	if msg, hint := explainInstall(errors.New("Access is denied. (0x80070005)"), "pc"); !strings.Contains(msg, "прав") || hint == "" {
		t.Fatalf("access denied: %q %q", msg, hint)
	}
	// the download failed
	in2 := &installer{jobs: map[string]*report.InstallState{}, ops: &fakeOps{},
		setup: func(context.Context) (string, error) { return "", errors.New("нет связи") }, localIP: func(string) string { return "192.168.0.9" }}
	in2.start(installCmd("d1", "127.0.0.1", cred), ri)
	if st := waitStage(t, in2, "d1", "error"); !strings.Contains(st.Error, "установщик") || !strings.Contains(st.Hint, "github") {
		t.Fatalf("download error: %+v", st)
	}
}
