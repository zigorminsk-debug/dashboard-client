//go:build windows

package agent

// Показ сообщения (см. message.go): WTSSendMessage в каждый сеанс вошедшего
// пользователя. Результат — короткий отчёт для журнала команд Zentrix CSL:
// где показано и что не получилось.

import (
	"fmt"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// MsgTitle is the fallback title of the message box; clientTitle() (1.0.67)
// prepends the client / server name when it is known.
const MsgTitle = "Zentrix CSL"

// msgClient: имя клиента/сервера из ответа Zentrix CSL (Reply.Client) —
// заголовок окна сообщения «Сообщение администратора · <клиент>».
var msgClient = ""

// SetMsgClient tells the message box who the administrator speaks for
// (the client name from the reply, 1.0.67).
func SetMsgClient(name string) { msgClient = strings.TrimSpace(name) }

// msgTitle returns the window title: «Сообщение администратора» + the
// client / server name, когда он известен (просьба владельца: окно должно
// приходить от администратора, а не от «Zentrix CSL»).
func msgTitle() string {
	if msgClient != "" {
		return "Сообщение администратора · " + msgClient
	}
	return "Сообщение администратора"
}

// messageToUsers shows the text in every interactive session (console, RDP;
// disconnected sessions included — the user sees it after reconnecting).
// The title of the box is «Сообщение администратора» (1.0.67): пользователи
// видят, кто говорит с ними, а не «Zentrix CSL» (просьба владельца).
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
		if err := winapi.SendMessage(s.ID, msgTitle(), text, timeout); err != nil {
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
