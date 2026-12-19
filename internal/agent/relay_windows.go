package agent

import (
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const relayRule = "Zentrix CSL Agent - главный агент"

// openRelayFirewall allows the relay port in Windows Firewall for the local
// subnet only and the domain / private profiles (never «Общедоступная сеть»).
func openRelayFirewall(port int) string {
	netsh := sysExe("netsh.exe")
	runHidden(20*time.Second, netsh, "advfirewall", "firewall", "delete", "rule", "name="+relayRule)
	out, err := runHidden(20*time.Second, netsh, "advfirewall", "firewall", "add", "rule", "name="+relayRule,
		"dir=in", "action=allow", "protocol=TCP", "localport="+strconv.Itoa(port), "remoteip=localsubnet", "profile=domain,private")
	if err != nil {
		return "правило не добавлено: " + strings.TrimSpace(out)
	}
	return ""
}

// relayNetProfiles: the adapters with their Windows network profile (a
// variable for the tests).
var relayNetProfiles = func() []report.NetProfile {
	out, _ := runPowerShell(netProfilesPS, 30*time.Second)
	return parseNetProfiles(string(out))
}

func closeRelayFirewall() {
	runHidden(20*time.Second, sysExe("netsh.exe"), "advfirewall", "firewall", "delete", "rule", "name="+relayRule)
}
