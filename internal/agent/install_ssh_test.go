package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/sshc"
)

// TestInstallAgentScriptInSync keeps the copy of install-agent.sh carried by
// the main agent identical to the one in the release.
func TestInstallAgentScriptInSync(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "installer", "linux", "install-agent.sh"))
	if err != nil {
		t.Fatalf("installer/linux/install-agent.sh: %v", err)
	}
	if string(b) != installAgentScript {
		t.Fatal("installer/linux/install-agent.sh и installAgentScript (install_script.go) разошлись — перегенерируйте копию из файла")
	}
	for _, want := range []string{"--asset-prefix", "{arch}", "sha256sum", "install.sh", "--no-install"} {
		if !strings.Contains(installAgentScript, want) {
			t.Fatalf("в install-agent.sh пропал фрагмент %q", want)
		}
	}
}

func TestValidLinuxTarget(t *testing.T) {
	for _, s := range []string{"10.0.0.5", "srv01.corp.local", "host:22", "host:2222", "srv-1"} {
		if !validLinuxTarget(s) {
			t.Errorf("validLinuxTarget(%q) = false, нужно true", s)
		}
	}
	for _, s := range []string{"", "10.0.0.5:70000", "10.0.0.5:x", "-bad", "bad name", "host:0"} {
		if validLinuxTarget(s) {
			t.Errorf("validLinuxTarget(%q) = true, нужно false", s)
		}
	}
}

// linuxTask builds an install-agent-linux command.
func linuxTask(id, target string, cred *report.Credential) report.Command {
	arg, _ := json.Marshal(report.InstallTask{ID: id, Target: target})
	return report.Command{ID: "c1", Action: "install-agent-linux", Arg: string(arg), Cred: cred}
}

func TestStartLinuxValidations(t *testing.T) {
	ri := relayInfo{port: 8767, fp: "FP1", key: "KEY1"}
	cred := &report.Credential{User: "root", Password: "pw"}
	// no credentials
	in := newInstaller()
	res := in.startLinux(linuxTask("i1", "10.0.0.5", nil), ri)
	if res.OK || !strings.Contains(res.Output, "не передана учётная запись") {
		t.Fatalf("res = %+v", res)
	}
	if j := in.jobs["i1"]; j == nil || j.Stage != "error" || !strings.Contains(j.Error, "учётная запись") {
		t.Fatalf("job = %+v", in.jobs["i1"])
	}
	// the main agent does not listen
	in = newInstaller()
	res = in.startLinux(linuxTask("i2", "10.0.0.5", cred), relayInfo{})
	if res.OK || !strings.Contains(res.Output, "не работает как главный агент") {
		t.Fatalf("res = %+v", res)
	}
	// a bad target
	in = newInstaller()
	res = in.startLinux(linuxTask("i3", "bad name", cred), ri)
	if res.OK || !strings.Contains(res.Output, "адрес должен быть") {
		t.Fatalf("res = %+v", res)
	}
	if j := in.jobs["i3"]; j == nil || j.Stage != "error" {
		t.Fatalf("job = %+v", in.jobs["i3"])
	}
	// bad characters in the relay key
	in = newInstaller()
	res = in.startLinux(linuxTask("i4", "10.0.0.5", cred), relayInfo{port: 8767, fp: "FP1", key: "KEY\n1"})
	if res.OK || !strings.Contains(res.Output, "недопустимые символы") {
		t.Fatalf("res = %+v", res)
	}
	// ok: queued (the background goroutine fails on the release fetch — fine)
	in = newInstaller()
	res = in.startLinux(linuxTask("i5", "10.0.0.5", cred), ri)
	if !res.OK || !strings.Contains(res.Output, "запущена") {
		t.Fatalf("res = %+v", res)
	}
	if j := in.jobs["i5"]; j == nil || j.Stage != "pending" {
		t.Fatalf("job = %+v", in.jobs["i5"])
	}
}

func TestExplainLinuxInstall(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{sshc.AuthError, "отклонил логин или пароль"},
		{fmt.Errorf("dial: %w", sshc.AuthError), "отклонил логин или пароль"},
		{&sshc.HostKeyError{Want: "AAA", Got: "BBB"}, "ключ SSH-хоста BBB не совпал"},
		{&sshc.ExitError{Status: 2}, "команда завершилась с кодом 2"},
		{context.DeadlineExceeded, "истекло время установки"},
		{errors.New("dial tcp 10.0.0.5:22: connect: connection refused"), "не принял соединение"},
		{errors.New("dial tcp: lookup srv: no such host"), "не удалось связаться"},
	}
	for _, c := range cases {
		msg, _ := explainLinuxInstall(c.err)
		if !strings.Contains(msg, c.want) {
			t.Errorf("explainLinuxInstall(%v) = %q, нет %q", c.err, msg, c.want)
		}
	}
	if msg, hint := explainLinuxInstall(&sshc.HostKeyError{Want: "AAA", Got: "BBB"}); hint == "" || !strings.Contains(hint, "повторите установку") {
		t.Errorf("hint = %q / %q", msg, hint)
	}
}

func TestLinuxTOFU(t *testing.T) {
	in := newInstaller()
	if in.linuxKey("h") != "" {
		t.Fatal("ключ должен быть пуст до первой установки")
	}
	in.setLinuxKey("h", "")
	if in.linuxKey("h") != "" {
		t.Fatal("пустой ключ не должен сохраняться")
	}
	in.setLinuxKey("h", "FP1")
	if in.linuxKey("h") != "FP1" {
		t.Fatal("ключ не сохранился")
	}
	in.delLinuxKey("h")
	if in.linuxKey("h") != "" {
		t.Fatal("ключ не удалён")
	}
}

func TestLinuxOutErrAndLastLine(t *testing.T) {
	if lastLine([]byte("one\r\ntwo\n")) != "two" {
		t.Fatal("lastLine")
	}
	long := strings.Repeat("x", 400)
	// «…» — три байта: 300 строковых + многоточие
	if n := len(lastLine([]byte(long))); n > 303 {
		t.Fatalf("lastLine не обрезает: %d байт", n)
	}
	err := linuxOutErr(errors.New("команда завершилась с кодом 1"), []byte("Ошибка: нужен curl\n"))
	if err.Error() != "команда завершилась с кодом 1: Ошибка: нужен curl" {
		t.Fatalf("err = %q", err.Error())
	}
	if got := linuxOutErr(errors.New("сбой"), nil); got.Error() != "сбой" {
		t.Fatalf("err = %q", got.Error())
	}
}

// TestLinuxInstallOverSSH walks runOneLinux against the in-memory sshc test
// server: the script is written, the install command runs, the job ends with
// «installed» and the host key is pinned.
func TestLinuxInstallOverSSH(t *testing.T) {
	var script string
	if b, err := os.ReadFile(filepath.Join("..", "..", "installer", "linux", "install-agent.sh")); err == nil {
		script = string(b)
	}
	writeCmd := "umask 077 && base64 -d > " + linuxScriptPath + " <<'NMEOF'\n" +
		base64.StdEncoding.EncodeToString([]byte(script)) + "\nNMEOF\nchmod +x " + linuxScriptPath
	const ver, key, fp, ip, relayPort = "1.0.197", "KEY1", "FP1", "192.0.2.1", 8767
	installCmd := linuxScriptPath + " --server https://" + ip + ":" + fmt.Sprint(relayPort) +
		" --key " + key + " --fp " + fp + " --from https://" + ip + ":" + fmt.Sprint(relayPort) +
		" --asset-prefix /api/v1/release/asset/ --file ZentrixCSL-Agent-linux-{arch}-" + ver + ".tar.gz"
	srv := sshc.TestServer{User: "root", Password: "pw", Commands: map[string]string{
		writeCmd:    "",
		installCmd:  "Скачиваю…\nКонтрольная сумма архива верна.\nУстанавливаю службу…\nПроверяю связь…",
		"rm -f " + linuxScriptPath: "",
	}}
	addr, err := srv.Start()
	if err != nil {
		t.Fatalf("test server: %v", err)
	}
	defer srv.Close()
	in := &installer{jobs: map[string]*report.InstallState{}, linuxKeys: map[string]string{},
		localIP: func(string) string { return ip }}
	in.runOneLinux(report.InstallTarget{ID: "j1", Target: addr}, ver,
		report.Credential{User: "root", Password: "pw"},
		relayInfo{port: relayPort, fp: fp, key: key})
	j := in.jobs["j1"]
	if j == nil || j.Stage != "installed" {
		t.Fatalf("job = %+v", j)
	}
	if in.linuxKey(addr) == "" {
		t.Fatal("ключ хоста не пиннится после установки")
	}
	// the same target again, but with a wrong password: the job ends with a
	// clear error and the pinned key survives
	in2 := &installer{jobs: map[string]*report.InstallState{}, linuxKeys: map[string]string{},
		localIP: func(string) string { return ip }}
	in2.setLinuxKey(addr, in.linuxKey(addr))
	in2.runOneLinux(report.InstallTarget{ID: "j2", Target: addr}, ver,
		report.Credential{User: "root", Password: "WRONG"},
		relayInfo{port: relayPort, fp: fp, key: key})
	j = in2.jobs["j2"]
	if j == nil || j.Stage != "error" || !strings.Contains(j.Error, "отклонил логин или пароль") {
		t.Fatalf("job = %+v", j)
	}
	if in2.linuxKey(addr) == "" {
		t.Fatal("ключ хоста не должен сбрасываться при ошибке пароля")
	}
	// a changed host key: the pinned key does not match — the job ends with a
	// clear error and the pin is forgotten
	in3 := &installer{jobs: map[string]*report.InstallState{}, linuxKeys: map[string]string{},
		localIP: func(string) string { return ip }}
	in3.setLinuxKey(addr, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	in3.runOneLinux(report.InstallTarget{ID: "j3", Target: addr}, ver,
		report.Credential{User: "root", Password: "pw"},
		relayInfo{port: relayPort, fp: fp, key: key})
	j = in3.jobs["j3"]
	if j == nil || j.Stage != "error" || !strings.Contains(j.Error, "ключ SSH-хоста") {
		t.Fatalf("job = %+v", j)
	}
	if in3.linuxKey(addr) != "" {
		t.Fatal("ключ хоста должен сбрасываться после несовпадения")
	}
}
