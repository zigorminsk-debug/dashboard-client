package agent

import (
	"fmt"
	"strings"
	"time"
)

// setNetPrivate makes the network of an adapter «Private» (Windows 8 /
// Server 2012 and newer): in «Public» the firewall rule of the main agent
// does not let the agents of the network in.
func setNetPrivate(alias string) error {
	out, err := runPowerShell("$ErrorActionPreference='Stop'; Set-NetConnectionProfile -InterfaceAlias "+psQuote(alias)+" -NetworkCategory Private; 'OK'", 60*time.Second)
	if err != nil || !strings.Contains(string(out), "OK") {
		msg := strings.TrimSpace(string(out))
		if msg == "" && err != nil {
			msg = err.Error()
		}
		return fmt.Errorf("профиль сети не изменён: %s (сеть домена так не меняется — её профиль задаёт контроллер домена)", trimStr(msg, 300))
	}
	return nil
}
