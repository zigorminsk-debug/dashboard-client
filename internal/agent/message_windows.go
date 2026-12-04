//go:build windows

package agent

// Показ сообщения (см. message.go): WTSSendMessage в каждый сеанс вошедшего
// пользователя. Результат — короткий отчёт для журнала команд NetMonitor:
// где показано и что не получилось.

import (
	"fmt"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// MsgTitle is the title of the message box.
const MsgTitle = "NetMonitor"

// messageToUsers shows the text in every interactive session (console, RDP;
// disconnected sessions included — the user sees it after reconnecting).
func messageToUsers(arg string) (string, error) {
	timeout, text, err := parseMsgArg(arg)
	if err != nil {
		return "", err
	}
	ss, ok := winapi.Sessions()
	if !ok {
		return "", fmt.Errorf("не удалось получить список сеансов Windows")
	}
	var shown, errs []string
	for _, s := range ss {
		switch s.State {
		case "active", "disconnected", "connectquery", "connected":
		default:
			continue
		}
		if err := winapi.SendMessage(s.ID, MsgTitle, text, timeout); err != nil {
			errs = append(errs, s.User+": "+err.Error())
			continue
		}
		where := "за компьютером"
		if !strings.HasPrefix(s.Station, "Console") {
			where = "RDP"
		}
		shown = append(shown, s.User+" ("+where+")")
	}
	if len(shown) == 0 {
		if len(errs) > 0 {
			return "", fmt.Errorf("%s", strings.Join(errs, "; "))
		}
		return "", fmt.Errorf("никто не вошёл в систему — показать некому")
	}
	res := fmt.Sprintf("Показано в %d сеансах: %s", len(shown), strings.Join(shown, ", "))
	switch {
	case timeout == 0:
		res += "; окно закроется кнопкой «ОК»"
	default:
		res += fmt.Sprintf("; закроется само через %d мин", (timeout+59)/60)
	}
	if len(errs) > 0 {
		res += "; не показано: " + strings.Join(errs, "; ")
	}
	return res, nil
}
