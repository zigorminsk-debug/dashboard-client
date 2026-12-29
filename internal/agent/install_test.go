package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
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
	failSvc error // runSvc (the service manager fallback)
	svcCmd  string
	failFor map[string]error // per computer
	block   chan struct{}
	cur     int
	peak    int // installations at a time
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
	f.cur++
	if f.cur > f.peak {
		f.peak = f.cur
	}
	fail := f.failRun
	if e, ok := f.failFor[t]; ok {
		fail = e
	}
	f.mu.Unlock()
	started()
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	f.cur--
	f.mu.Unlock()
	f.note("run " + t)
	return fail
}
func (f *fakeOps) runSvc(ctx context.Context, t string, c report.Credential, cmd string, started func()) error {
	f.mu.Lock()
	f.svcCmd = cmd
	fail := f.failSvc
	f.mu.Unlock()
	started()
	f.note("svc " + t)
	return fail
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
		setup: func(context.Context, bool) (string, error) { return "/tmp/setup.exe", nil }, localIP: func(string) string { return "192.168.0.9" }}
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
	for _, s := range []string{`"C:\Windows\Temp\ZentrixCSL-Agent-Setup.exe"`, "/VERYSILENT", "/SERVER=https://192.168.0.9:8767", "/KEY=k1", "/FP=ab:12"} {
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
		setup: func(context.Context, bool) (string, error) { return "x", nil }, localIP: func(string) string { return "192.168.0.9" }}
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
	ops := &fakeOps{failRun: errors.New("Сервер RPC недоступен. (Исключение из HRESULT: 0x800706BA)"), block: make(chan struct{}),
		failSvc: &installErr{"компьютер 127.0.0.1 не отвечает ни по WMI, ни диспетчеру служб", wmiFirewallHint("127.0.0.1")}}
	in := &installer{jobs: map[string]*report.InstallState{}, ops: ops,
		setup: func(context.Context, bool) (string, error) { return "x", nil }, localIP: func(string) string { return "192.168.0.9" }}
	ri := relayInfo{port: 8767, fp: "ab", key: "k1"}
	cred := &report.Credential{User: "a", Password: "b"}
	for _, id := range []string{"e1", "e2", "e3"} {
		if res := in.start(installCmd(id, "127.0.0.1", cred), ri); !res.OK {
			t.Fatalf("start %s: %+v", id, res)
		}
		waitStage(t, in, id, "wait")
	}
	// the 4th waits in the queue (1.0.40; it was refused before)
	if res := in.start(installCmd("e4", "127.0.0.1", cred), ri); !res.OK {
		t.Fatalf("4th: %+v", res)
	}
	time.Sleep(100 * time.Millisecond)
	if st := waitStage(t, in, "e4", "pending", "wait"); st.Stage != "pending" {
		t.Fatal("more than 3 installations at a time")
	}
	close(ops.block)
	waitStage(t, in, "e4", "error")
	st := waitStage(t, in, "e1", "error")
	if !strings.Contains(st.Error, "WMI") || !strings.Contains(st.Hint, "Enable-NetFirewallRule -Name WMI-WINMGMT-In-TCP,WMI-RPCSS-In-TCP,WMI-ASYNC-In-TCP") {
		t.Fatalf("explanation: %+v", st)
	}
	if msg, hint := explainInstall(errors.New("The RPC server is unavailable. (Exception from HRESULT: 0x800706BA)"), "pc"); !strings.Contains(msg, "WMI") || !strings.Contains(hint, "WMI-RPCSS-In-TCP") {
		t.Fatalf("rpc: %q %q", msg, hint)
	}
	if msg, hint := explainInstall(errors.New("Access is denied. (0x80070005)"), "pc"); !strings.Contains(msg, "прав") || hint == "" {
		t.Fatalf("access denied: %q %q", msg, hint)
	}
	// the download failed
	in2 := &installer{jobs: map[string]*report.InstallState{}, ops: &fakeOps{},
		setup: func(context.Context, bool) (string, error) { return "", errors.New("нет связи") }, localIP: func(string) string { return "192.168.0.9" }}
	in2.start(installCmd("d1", "127.0.0.1", cred), ri)
	if st := waitStage(t, in2, "d1", "error"); !strings.Contains(st.Error, "установщик") || !strings.Contains(st.Hint, "github") {
		t.Fatalf("download error: %+v", st)
	}
}

// One command, many computers: the installer is taken once, at most 3 run at
// a time, the others wait; a failure does not stop the rest.
func TestInstallerBatch(t *testing.T) {
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	defer log.SetOutput(os.Stderr)
	ops := &fakeOps{block: make(chan struct{}), failFor: map[string]error{"10.0.0.3": errors.New("Access is denied. (0x80070005)")}}
	var setups int
	var smu sync.Mutex
	in := &installer{jobs: map[string]*report.InstallState{}, ops: ops,
		setup: func(context.Context, bool) (string, error) {
			smu.Lock()
			setups++
			smu.Unlock()
			return "/tmp/setup.exe", nil
		}, localIP: func(string) string { return "10.0.0.1" }}
	ri := relayInfo{port: 8767, fp: "ab", key: "k1"}
	task := report.InstallTask{}
	for i := 2; i <= 8; i++ {
		ip := "10.0.0." + string(rune('0'+i))
		task.Batch = append(task.Batch, report.InstallTarget{ID: "b" + ip, Target: ip})
	}
	task.Batch = append(task.Batch, report.InstallTarget{ID: "bad", Target: "pc'; calc"})
	arg, _ := json.Marshal(task)
	secret := "Batch-S3cret"
	cmd := report.Command{ID: "c1", Action: "install-agent", Arg: string(arg), Cred: &report.Credential{User: "CORP\\adm", Password: secret}}
	res := in.start(cmd, ri)
	if !res.OK || !strings.Contains(res.Output, "7 компьютеров") {
		t.Fatalf("start: %+v", res)
	}
	if st := waitStage(t, in, "bad", "error"); !strings.Contains(st.Error, "адрес") {
		t.Fatalf("bad address: %+v", st)
	}
	waitStage(t, in, "b10.0.0.2", "wait")
	time.Sleep(150 * time.Millisecond)
	r := &report.Report{}
	in.attach(r)
	pending := 0
	for _, s := range r.Installs {
		if s.Stage == "pending" {
			pending++
		}
	}
	if pending != 4 {
		t.Fatalf("queued: %d (%+v)", pending, r.Installs)
	}
	// the same command delivered again does not start a second round
	if res := in.start(cmd, ri); !res.OK {
		t.Fatalf("repeat: %+v", res)
	}
	close(ops.block)
	for i := 2; i <= 8; i++ {
		ip := "10.0.0." + string(rune('0'+i))
		want := "installed"
		if ip == "10.0.0.3" {
			want = "error"
		}
		if st := waitStage(t, in, "b"+ip, "installed", "error"); st.Stage != want {
			t.Fatalf("%s: %+v", ip, st)
		}
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if ops.peak > installMax || ops.peak < 2 {
		t.Fatalf("at a time: %d", ops.peak)
	}
	smu.Lock()
	defer smu.Unlock()
	if setups != 1 {
		t.Fatalf("installer taken %d times", setups)
	}
	if strings.Contains(logBuf.String(), secret) || strings.Contains(res.Output, secret) {
		t.Fatal("password leaked")
	}
	// more than 50 computers in one command, or no login
	big := report.InstallTask{}
	for i := 0; i < installQueueMax+1; i++ {
		big.Batch = append(big.Batch, report.InstallTarget{ID: fmt.Sprintf("x%d", i), Target: "10.0.1.1"})
	}
	arg, _ = json.Marshal(big)
	if res := in.start(report.Command{ID: "c2", Action: "install-agent", Arg: string(arg), Cred: &report.Credential{User: "a", Password: "b"}}, ri); res.OK {
		t.Fatal("51 computers accepted")
	}
	arg, _ = json.Marshal(report.InstallTask{Batch: []report.InstallTarget{{ID: "n1", Target: "10.0.1.1"}}})
	if res := in.start(report.Command{ID: "c3", Action: "install-agent", Arg: string(arg)}, ri); res.OK {
		t.Fatal("no login accepted")
	}
}

// WMI closed by the firewall, SMB open: the installer starts through the
// service manager (1.0.47); a login problem does not go there.
func TestInstallerSCMFallback(t *testing.T) {
	ops := &fakeOps{failRun: errors.New("Сервер RPC недоступен. (Исключение из HRESULT: 0x800706BA)")}
	in := &installer{jobs: map[string]*report.InstallState{}, ops: ops,
		setup: func(context.Context, bool) (string, error) { return "x", nil }, localIP: func(string) string { return "192.168.0.9" }}
	ri := relayInfo{port: 8767, fp: "ab", key: "k1"}
	cred := &report.Credential{User: "a", Password: "b"}
	in.start(installCmd("f1", "192.168.0.23", cred), ri)
	if st := waitStage(t, in, "f1", "installed", "error"); st.Stage != "installed" {
		t.Fatalf("fallback: %+v", st)
	}
	ops.mu.Lock()
	want := "connect 192.168.0.23,copy 192.168.0.23,run 192.168.0.23,svc 192.168.0.23,remove 192.168.0.23,disconnect 192.168.0.23"
	if strings.Join(ops.calls, ",") != want || ops.svcCmd != ops.cmdline || !strings.Contains(ops.svcCmd, "/KEY=k1") {
		t.Fatalf("calls: %v %q", ops.calls, ops.svcCmd)
	}
	ops.calls, ops.failRun = nil, errors.New("Access is denied. (0x80070005)")
	ops.mu.Unlock()
	in.start(installCmd("f2", "192.168.0.24", cred), ri)
	if st := waitStage(t, in, "f2", "installed", "error"); st.Stage != "error" {
		t.Fatalf("access denied: %+v", st)
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	for _, c := range ops.calls {
		if strings.HasPrefix(c, "svc") {
			t.Fatal("access denied must not try the service manager")
		}
	}
	if wmiBlocked(&installErr{"0x800706ba", ""}) {
		t.Fatal("an explained error is final")
	}
}

// probeSMBVerdict: порт 445 (или 139) открыт — продолжаем; иначе ping отличает
// выключенный компьютер от закрытого «Общего доступа к файлам»; неразрешённое
// имя пропускает пробу (диагностику продолжит smbError).
func TestProbeSMBVerdict(t *testing.T) {
	open445 := func(host, port string, ms int) error {
		if port != "445" {
			return errors.New("closed")
		}
		return nil
	}
	open139 := func(host, port string, ms int) error {
		if port != "139" {
			return errors.New("closed")
		}
		return nil
	}
	closed := func(host, port string, ms int) error { return errors.New("closed") }
	ip := net.IPv4(192, 168, 1, 171)
	fBase := smbProbeFns{
		dial:   closed,
		lookup: func(host string) (net.IP, error) { return ip, nil },
		ping:   func(net.IP, int) error { return nil },
	}

	if probeSMBVerdict("x", "x", smbProbeFns{dial: open445}) != nil {
		t.Fatal("445 open must pass")
	}
	if probeSMBVerdict("x", "x", smbProbeFns{dial: open139}) != nil {
		t.Fatal("139 open must pass (NetBIOS fallback)")
	}
	if probeSMBVerdict("x", "x", smbProbeFns{dial: closed, lookup: func(string) (net.IP, error) { return nil, errors.New("no name") }}) != nil {
		t.Fatal("unresolved name must skip the probe")
	}

	f := fBase
	f.ping = func(net.IP, int) error { return errors.New("timeout") }
	e := probeSMBVerdict("192.168.1.171", "192.168.1.171", f)
	if e == nil || !strings.Contains(e.msg, "не отвечает на ping") {
		t.Fatalf("ping fail: %+v", e)
	}

	e = probeSMBVerdict("192.168.1.171", "192.168.1.171", fBase)
	if e == nil || !strings.Contains(e.msg, "порт 445") || !strings.Contains(e.hint, "Общий доступ к файлам и принтерам") {
		t.Fatalf("ping ok: %+v", e)
	}
}

// typed-nil (1.0.122): probeSMB returns *installErr as error — a plain nil
// verdict used to become (*installErr)(nil) in the interface («err != nil»
// on a successful probe), and explainInstall dereferenced it — a panic.
func TestExplainInstallTypedNil(t *testing.T) {
	var e error = (*installErr)(nil)
	if e == nil {
		t.Fatal("the typed nil is not nil by interface — that is the bug")
	}
	// must not panic and must fall through to the generic message
	if msg, _ := explainInstall(e, "pc"); msg == "" {
		t.Fatal("a message is required")
	}
	if msg, _ := explainInstall(nil, "pc"); msg == "" {
		t.Fatal("nil error must not panic either")
	}
}

// Сеть, набранная руками вместо компьютера, — понятная подсказка про поле
// «Сеть вручную», а не безличное «недопустимый адрес».
func TestInstallTypedNetworkHint(t *testing.T) {
	in := &installer{jobs: map[string]*report.InstallState{}, ops: &fakeOps{},
		setup:   func(context.Context, bool) (string, error) { return "/tmp/setup.exe", nil },
		localIP: func(string) string { return "10.0.0.1" }}
	ri := relayInfo{port: 8767, fp: "ab", key: "k1"}
	cred := &report.Credential{User: `CORP\admin`, Password: "x"}
	res := in.start(installCmd("n1", "26.1.2.0/24", cred), ri)
	if res.OK || !strings.Contains(res.Output, "сеть") || !strings.Contains(res.Output, "Сеть вручную") {
		t.Fatalf("network: %+v", res)
	}
	if st := in.jobs["n1"]; st == nil || st.Stage != "error" || !strings.Contains(st.Error, "Сеть вручную") {
		t.Fatalf("job: %+v", st)
	}
	res = in.start(installCmd("n2", "192.168.1.10-192.168.1.20", cred), ri)
	if res.OK || !strings.Contains(res.Output, "диапазон") {
		t.Fatalf("range: %+v", res)
	}
	res = in.start(installCmd("n3", "pc'; calc", cred), ri)
	if res.OK || !strings.Contains(res.Output, "недопустимый адрес") {
		t.Fatalf("junk: %+v", res)
	}
}

// 1.0.295: InstallTask.Light — главный агент берёт установщик лёгкой версии
// (setup с light=true) и сообщает об этом в ответе команды.
func TestInstallerLight(t *testing.T) {
	ops := &fakeOps{}
	var got []bool
	var mu sync.Mutex
	in := &installer{jobs: map[string]*report.InstallState{}, ops: ops,
		setup: func(_ context.Context, light bool) (string, error) {
			mu.Lock()
			got = append(got, light)
			mu.Unlock()
			return "/tmp/setup.exe", nil
		}, localIP: func(string) string { return "192.168.0.9" }}
	ri := relayInfo{port: 8767, fp: "ab:12", key: "k1"}
	c := report.Command{ID: "c-l1", Action: "install-agent", Arg: `{"id":"l1","target":"127.0.0.1","light":true}`, Cred: &report.Credential{User: "admin", Password: "pw"}}
	res := in.start(c, ri)
	if !res.OK || !strings.Contains(res.Output, "лёгкой версии") {
		t.Fatalf("start: %+v", res)
	}
	if st := waitStage(t, in, "l1", "installed", "error"); st.Stage != "installed" {
		t.Fatalf("result: %+v", st)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || !got[0] {
		t.Fatalf("setup light: %v", got)
	}
	if n, old := setupAsset(true); n != "ZentrixCSL-Agent-Light-Setup.exe" || len(old) != 1 {
		t.Fatalf("setupAsset(light): %s %v", n, old)
	}
	if n, old := setupAsset(false); n != "ZentrixCSL-Agent-Setup.exe" || len(old) != 2 {
		t.Fatalf("setupAsset(full): %s %v", n, old)
	}
	// маска полной версии не задевает кэш лёгкой
	if ok, _ := filepath.Match("ZentrixCSL-Agent-Setup*.exe", "ZentrixCSL-Agent-Light-Setup-1.0.295.exe"); ok {
		t.Fatal("очистка кэша полной версии удалит установщик лёгкой")
	}
}
