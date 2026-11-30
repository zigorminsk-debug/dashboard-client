package agent

import (
	"os"
	"testing"
)

func TestAppKindCatalog(t *testing.T) {
	cases := []struct{ name, path, display, want string }{
		{"1C:Enterprise 8.3 Server Agent (x86-64)", `"C:\Program Files\1cv8\8.3.24.1548\bin\ragent.exe" -srvc`, "Агент сервера 1С:Предприятия 8.3", "1c"},
		{"1C:Enterprise 8.3 Remote Server", `"C:\Program Files\1cv8\8.3.24.1548\bin\ras.exe" cluster --service`, "1C:Enterprise 8.3 Remote Server", "1c-ras"},
		{"1C:Enterprise 8.3 Configuration Repository Server", `"C:\Program Files\1cv8\8.3.24\bin\crserver.exe" -srvc`, "", "1c-crserver"},
		{"hasplms", `C:\Windows\system32\hasplms.exe -run`, "Sentinel LDK License Manager", "hasp"},
		{"1C License Server", `C:\Program Files\1C\licence\bin\licenceserver.exe`, "Сервер лицензирования 1С", "1c-license"},
		{"KerioConnect", `C:\Program Files\Kerio\MailServer\mailserver.exe`, "Kerio Connect", "kerio-connect"},
		{"KerioVPNClient", `C:\Program Files\Kerio\VPN Client\kvpncsvc.exe`, "Kerio Control VPN Client", "kerio-vpn"},
		{"W3SVC", `C:\Windows\system32\svchost.exe -k iissvcs`, "World Wide Web Publishing Service", "iis"},
		{"Apache2.4", `"C:\Apache24\bin\httpd.exe" -k runservice`, "Apache2.4", "apache"},
		{"TermServLicensing", "", "Remote Desktop Licensing", "rds-license"},
		{"NTDS", "", "Active Directory Domain Services", "ad"},
		{"DHCPServer", "", "DHCP Server", "dhcp"},
		{"MSSQL$SQLEXPRESS", `"C:\Program Files\Microsoft SQL Server\MSSQL15.SQLEXPRESS\MSSQL\Binn\sqlservr.exe" -sSQLEXPRESS`, "SQL Server (SQLEXPRESS)", "mssql"},
		{"MyAppService", `C:\app\svc.exe`, "My App", "custom"},
	}
	for _, c := range cases {
		if got := appKind(c.name, c.path, c.display); got != c.want {
			t.Errorf("appKind(%q) = %s, want %s", c.name, got, c.want)
		}
	}
}

func TestWatchServicesList(t *testing.T) {
	dir := t.TempDir()
	os.Setenv("NM_AGENT_DIR", dir)
	defer os.Unsetenv("NM_AGENT_DIR")
	svcMu.Lock()
	svcWatch, svcOK = nil, false
	svcMu.Unlock()
	if !SetWatchServices([]string{" Kerio Operator ", "kerio operator", "bad'; rm", "VeeamBackupSvc"}) {
		t.Fatal("change expected")
	}
	if got := watchServices(); len(got) != 2 || got[0] != "Kerio Operator" || got[1] != "VeeamBackupSvc" {
		t.Fatalf("list: %q", got)
	}
	if SetWatchServices([]string{"Kerio Operator", "VeeamBackupSvc"}) {
		t.Fatal("no change expected")
	}
	// survives a restart
	svcMu.Lock()
	svcWatch, svcOK = nil, false
	svcMu.Unlock()
	if got := watchServices(); len(got) != 2 {
		t.Fatalf("persisted list: %q", got)
	}
	if p := psWatchPrefix([]string{"O'Brien svc", "X"}); p != "$NMWatch = @('O''Brien svc','X')\n" {
		t.Fatalf("prefix: %s", p)
	}
	SetWatchServices(nil)
}
