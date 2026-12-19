package agent

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

var (
	modMpr                   = syscall.NewLazyDLL("mpr.dll")
	procWNetAddConnection2W  = modMpr.NewProc("WNetAddConnection2W")
	procWNetCancelConnection = modMpr.NewProc("WNetCancelConnection2W")
)

type netResource struct {
	Scope, Type, DisplayType, Usage          uint32
	LocalName, RemoteName, Comment, Provider *uint16
}

type winOps struct{}

func newRemoteOps() remoteOps { return winOps{} }

func adminShare(target string) string { return `\\` + target + `\ADMIN$` }

// smbProbeReal: the real probes of probeSMB — TCP 445/139, the address
// lookup and one ICMP echo (winapi.Ping needs no administrator rights).
var smbProbeReal = smbProbeFns{
	dial: func(host, port string, ms int) error {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), time.Duration(ms)*time.Millisecond)
		if err == nil {
			c.Close()
		}
		return err
	},
	lookup: func(host string) (net.IP, error) {
		a, err := net.ResolveIPAddr("ip4", host)
		if err != nil {
			return nil, err
		}
		return a.IP, nil
	},
	ping: func(ip net.IP, ms int) error {
		_, err := winapi.Ping(ip, nil, time.Duration(ms)*time.Millisecond)
		return err
	},
}

// probeSMB: the pre-flight check of connect — the exact cause while the
// credentials do not matter yet.
func probeSMB(target string) error {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	// probeSMBVerdict returns *installErr: a plain nil there would be a
	// typed nil in the error interface («err != nil» on success — 1.0.122)
	if v := probeSMBVerdict(target, host, smbProbeReal); v != nil {
		return v
	}
	return nil
}

// connect: an SMB session to ADMIN$ with the login (WNetAddConnection2 — the
// password goes straight to Windows, not through a command line).
func (winOps) connect(target string, cred report.Credential) error {
	if err := probeSMB(target); err != nil {
		return err
	}
	share := adminShare(target)
	remote, _ := syscall.UTF16PtrFromString(share)
	user, _ := syscall.UTF16PtrFromString(cred.User)
	pass, _ := syscall.UTF16PtrFromString(cred.Password)
	nr := netResource{Type: 1 /* RESOURCETYPE_DISK */, RemoteName: remote}
	call := func() uintptr {
		r, _, _ := procWNetAddConnection2W.Call(uintptr(unsafe.Pointer(&nr)), uintptr(unsafe.Pointer(pass)), uintptr(unsafe.Pointer(user)), 0)
		return r
	}
	rc := call()
	if rc == 1219 { // ERROR_SESSION_CREDENTIAL_CONFLICT: an old session with other credentials
		procWNetCancelConnection.Call(uintptr(unsafe.Pointer(remote)), 0, 1)
		rc = call()
	}
	if rc != 0 {
		return smbError(rc, target)
	}
	return nil
}

func smbError(rc uintptr, target string) error {
	switch rc {
	case 53, 64, 121, 1231, 1232:
		return &installErr{"компьютер " + target + " недоступен по сети или закрыт порт 445 (общий доступ к файлам)",
			"Проверьте, что компьютер включён и виден с главного агента. На нём должен быть включён «Общий доступ к файлам и принтерам» и разрешено правило брандмауэра «Общий доступ к файлам и принтерам (SMB-входящий трафик)»."}
	case 67:
		return &installErr{"на " + target + " нет административного ресурса ADMIN$", "Ресурс ADMIN$ отключён (AutoShareServer/AutoShareWks = 0 в реестре). Включите его или установите агента вручную."}
	case 1326, 86, 2202:
		return &installErr{"неверный логин или пароль", "Укажите учётную запись в виде ДОМЕН\\пользователь (или ИМЯ-КОМПЬЮТЕРА\\Администратор для локальной)."}
	case 5:
		return &installErr{"нет прав администратора на " + target, "Нужна учётная запись администратора этого компьютера. Локальные учётные записи, кроме встроенной «Администратор», по сети работают без прав администратора (UAC): используйте доменную учётную запись."}
	case 1909:
		return &installErr{"учётная запись заблокирована", "Учётная запись заблокирована после неудачных попыток входа — разблокируйте её или укажите другую."}
	case 1330, 1907:
		return &installErr{"срок действия пароля истёк", "Смените пароль учётной записи и повторите."}
	case 1331:
		return &installErr{"учётная запись отключена", "Укажите другую учётную запись администратора."}
	case 1311:
		return &installErr{"нет связи с контроллером домена для проверки пароля", "Главный агент или компьютер не видит контроллер домена."}
	case 1385, 1327:
		return &installErr{"учётной записи запрещён вход по сети", "Политика безопасности запрещает этой учётной записи сетевой вход — используйте другую."}
	}
	return &installErr{fmt.Sprintf("не удалось подключиться к %s (ошибка Windows %d)", adminShare(target), rc), ""}
}

func (winOps) copyFile(local, target string) error {
	dst := filepath.Join(adminShare(target), "Temp", remoteSetupName)
	in, err := os.Open(local)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		if os.IsPermission(err) {
			return &installErr{"нет прав на запись в " + adminShare(target) + `\Temp`, "Нужна учётная запись администратора этого компьютера."}
		}
		return &installErr{"установщик не скопирован на " + target + ": " + err.Error(), ""}
	}
	_, err = io.Copy(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
		return &installErr{"копирование установщика на " + target + " прервано: " + err.Error(), ""}
	}
	return nil
}

func (winOps) remove(target string) {
	os.Remove(filepath.Join(adminShare(target), "Temp", remoteSetupName))
}

func (winOps) disconnect(target string) {
	remote, _ := syscall.UTF16PtrFromString(adminShare(target))
	procWNetCancelConnection.Call(uintptr(unsafe.Pointer(remote)), 0, 1)
}

// run starts the installer on target through WMI and waits for it to end.
// The login is read by PowerShell from stdin: it is not on any command line.
func (winOps) run(ctx context.Context, target string, cred report.Credential, cmdline string, started func()) error {
	script := `$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8
try {
$d={param($x) [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($x))}
$u=& $d ([Console]::In.ReadLine()); $p=& $d ([Console]::In.ReadLine())
$s=New-Object System.Security.SecureString; foreach($ch in $p.ToCharArray()){ $s.AppendChar($ch) }; $p=$null
$c=New-Object System.Management.Automation.PSCredential($u,$s)
$r=Invoke-WmiMethod -ComputerName ` + psQuote(target) + ` -Credential $c -Class Win32_Process -Name Create -ArgumentList ` + psQuote(cmdline) + `
if($r.ReturnValue -ne 0){ Write-Output ('RC:'+$r.ReturnValue); exit 3 }
$id=$r.ProcessId; Write-Output ('PID:'+$id)
$t=0
while($t -lt 900){ Start-Sleep 5; $t+=5
  try { $x=Get-WmiObject -ComputerName ` + psQuote(target) + ` -Credential $c -Class Win32_Process -Filter ('ProcessId='+$id) } catch { $x=$true }
  if(-not $x){ Write-Output 'DONE'; exit 0 } }
Write-Output 'TIMEOUT'; exit 4
} catch { Write-Output ('ERR:'+$_.Exception.Message); exit 2 }`
	u := utf16Encode(script)
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	if _, err := os.Stat(ps); err != nil {
		ps = "powershell.exe"
	}
	cctx, cancel := context.WithTimeout(ctx, 17*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", u)
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	io.WriteString(stdin, base64Std([]byte(cred.User))+"\n"+base64Std([]byte(cred.Password))+"\n")
	stdin.Close()
	var last string
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(string(sc.Bytes()), "\ufeff"))
		switch {
		case strings.HasPrefix(line, "PID:"):
			started()
		case line != "":
			last = line
		}
	}
	cmd.Wait()
	switch {
	case last == "DONE":
		return nil
	case last == "TIMEOUT":
		return &installErr{"установщик на " + target + " работает дольше 15 минут", "Проверьте компьютер: возможно, установка ждёт перезагрузки или зависла."}
	case strings.HasPrefix(last, "RC:"):
		rc, _ := strconv.Atoi(strings.TrimPrefix(last, "RC:"))
		switch rc {
		case 2:
			return &installErr{"нет прав администратора на " + target + " (WMI отказал в запуске)", "Нужна учётная запись администратора этого компьютера."}
		case 9:
			return &installErr{"на " + target + " не найден скопированный установщик", "Антивирус мог удалить файл C:\\Windows\\Temp\\ZentrixCSL-Agent-Setup.exe — добавьте его в исключения."}
		}
		return &installErr{fmt.Sprintf("WMI не запустил установщик на %s (код %d)", target, rc), ""}
	case strings.HasPrefix(last, "ERR:"):
		return fmt.Errorf("%s", strings.TrimPrefix(last, "ERR:"))
	}
	if cctx.Err() != nil {
		return &installErr{"установка на " + target + " прервана по времени", ""}
	}
	return &installErr{"PowerShell на главном агенте завершился без результата", last}
}

func utf16Encode(s string) string {
	u := syscall.StringToUTF16(s)
	u = u[:len(u)-1]
	b := make([]byte, len(u)*2)
	for i, v := range u {
		b[i*2], b[i*2+1] = byte(v), byte(v>>8)
	}
	return base64Std(b)
}

// runSvc starts the installer through the service control manager of target
// (a temporary service over the SMB session, like PsExec) when WMI is closed
// by the firewall, and waits for it to end: the copied installer cannot be
// deleted while it runs (Inno Setup keeps its stub running until the end).
func (winOps) runSvc(ctx context.Context, target string, cred report.Credential, cmdline string, started func()) error {
	ipc, _ := syscall.UTF16PtrFromString(`\\` + target + `\IPC$`)
	user, _ := syscall.UTF16PtrFromString(cred.User)
	pass, _ := syscall.UTF16PtrFromString(cred.Password)
	nr := netResource{Type: 0 /* RESOURCETYPE_ANY */, RemoteName: ipc}
	if rc, _, _ := procWNetAddConnection2W.Call(uintptr(unsafe.Pointer(&nr)), uintptr(unsafe.Pointer(pass)), uintptr(unsafe.Pointer(user)), 0); rc == 0 {
		defer procWNetCancelConnection.Call(uintptr(unsafe.Pointer(ipc)), 0, 1)
	}
	// «start» detaches the installer: the service process (cmd) is stopped by
	// the service manager in 30 s, the installer keeps running
	bin := `%SystemRoot%\System32\cmd.exe /c start "" /b ` + cmdline
	if err := winapi.RemoteRunOnce(target, remoteSvcName, "Zentrix CSL Agent remote setup", bin); err != nil {
		return scmInstallErr(err, target)
	}
	started()
	copyPath := filepath.Join(adminShare(target), "Temp", remoteSetupName)
	for waited := 0; ; waited += 5 {
		select {
		case <-ctx.Done():
			return &installErr{"установка на " + target + " прервана по времени", ""}
		case <-time.After(5 * time.Second):
		}
		if err := os.Remove(copyPath); err == nil || os.IsNotExist(err) {
			break
		}
		if waited >= 900 {
			return &installErr{"установщик на " + target + " работает дольше 15 минут", "Проверьте компьютер: возможно, установка ждёт перезагрузки или зависла."}
		}
	}
	st, err := winapi.RemoteServiceState(target, ServiceName)
	if err == nil && st == "not installed" {
		return &installErr{"установщик на " + target + " завершился, но служба агента не появилась",
			"Возможно, установщик не запустился или его удалил антивирус. Посмотрите на том компьютере журнал «Система» (служба " + remoteSvcName + ") и установите агента вручную."}
	}
	return nil
}

// scmInstallErr: the failure of the remote service manager in plain words.
func scmInstallErr(err error, target string) error {
	se, ok := err.(*winapi.SCMError)
	if !ok {
		return &installErr{"установщик не запущен на " + target + ": " + err.Error(), ""}
	}
	switch se.Code {
	case 5:
		return &installErr{"нет прав администратора на " + target + " (диспетчер служб отказал)", "Нужна учётная запись администратора этого компьютера. Локальные учётные записи, кроме встроенной «Администратор», по сети работают без прав администратора (UAC): используйте доменную учётную запись."}
	case 1722, 1726, 1753:
		return &installErr{"компьютер " + target + " не отвечает ни по WMI, ни диспетчеру служб", wmiFirewallHint(target)}
	}
	return &installErr{fmt.Sprintf("диспетчер служб %s не запустил установщик (%s)", target, se.Error()), wmiFirewallHint(target)}
}
