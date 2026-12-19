package agent

// Сообщение пользователям на экран (1.0.48, пункт 5 плана): команда «msg»
// показывает окно с текстом в каждом сеансе вошедшего пользователя — за
// компьютером и в RDP. Механизм — WTSSendMessage (wtsapi32), тот же, что у
// msg.exe: служба агента работает в сеансе 0 и сама ничего не рисует, а
// Windows показывает окно в сеансе пользователя. Код на экране не
// выполняется — только текст.
//
// Аргумент команды: «<секунды>|<текст>» (префикс с таймаутом необязателен;
// 0 — ждать нажатия ОК). Здесь — разбор, очистка и лимиты (общие для команды
// Zentrix CSL и локальной консоли), показ — message_windows.go.

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// MsgMaxText: a long text is unreadable in a message box anyway.
	MsgMaxText = 1000
	// MsgDefaultTimeout: the box closes itself after 5 minutes, so a forgotten
	// window does not stay on the screen for days.
	MsgDefaultTimeout = 300
	msgMaxTimeout     = 86400 // 0 — wait for OK; more than a day makes no sense
)

// parseMsgArg splits «<sec>|<text>» («» prefix — the default timeout) and
// validates the result. An error means the command must not run.
func parseMsgArg(arg string) (timeout int, text string, err error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return 0, "", fmt.Errorf("текст сообщения пуст — нечего показывать")
	}
	timeout = MsgDefaultTimeout
	if i := strings.IndexByte(arg, '|'); i >= 0 && i <= 6 {
		if n, e := strconv.Atoi(strings.TrimSpace(arg[:i])); e == nil {
			if n < 0 || n > msgMaxTimeout {
				return 0, "", fmt.Errorf("таймаут %d с недопустим (0 — ждать ОК, до %d с)", n, msgMaxTimeout)
			}
			timeout, arg = n, arg[i+1:]
		}
	}
	text = sanitizeMsgText(arg)
	if text == "" {
		return 0, "", fmt.Errorf("текст сообщения пуст — нечего показывать")
	}
	return timeout, text, nil
}

// sanitizeMsgText keeps the text printable: newlines stay as line breaks,
// other control characters and the NULs the API would truncate on are gone;
// the text is bounded by MsgMaxText runes.
func sanitizeMsgText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r':
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
				b.WriteRune('\n')
			}
		case r == '\t' || r >= 0x20 && r != 0x7f:
			b.WriteRune(r)
		}
		if b.Len() >= MsgMaxText*4 { // UTF-8 bound; the runes are trimmed below
			break
		}
	}
	out := strings.Trim(strings.Join(strings.Fields(strings.TrimSpace(b.String())), " "), "")
	// strings.Fields collapses the newlines too — restore the line breaks
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if line != "" || len(lines) > 0 {
			lines = append(lines, line)
		}
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	out = strings.TrimRight(strings.Join(lines, "\n"), " ")
	r := []rune(out)
	if len(r) > MsgMaxText {
		out = strings.TrimSpace(string(r[:MsgMaxText])) + "…"
	}
	return out
}
