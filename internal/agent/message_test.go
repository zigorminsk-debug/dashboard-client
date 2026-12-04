package agent

// Tests of the on-screen message (1.0.48): the argument parsing and the text
// sanitization. The showing itself (message_windows.go) needs Windows — only
// its input format is checked here.

import (
	"strings"
	"testing"
)

func TestParseMsgArg(t *testing.T) {
	// the default timeout without the prefix
	tm, text, err := parseMsgArg("Перезагрузка в 18:00")
	if err != nil || tm != MsgDefaultTimeout || text != "Перезагрузка в 18:00" {
		t.Fatalf("no prefix: %d %q %v", tm, text, err)
	}
	// the explicit prefix
	if tm, text, _ := parseMsgArg("0|Ждать ОК"); tm != 0 || text != "Ждать ОК" {
		t.Errorf("0|: %d %q", tm, text)
	}
	if tm, _, _ := parseMsgArg("1800|На полчаса"); tm != 1800 {
		t.Errorf("1800|: %d", tm)
	}
	// bad values
	if _, _, err := parseMsgArg(""); err == nil {
		t.Error("empty is accepted")
	}
	if _, _, err := parseMsgArg("   "); err == nil {
		t.Error("spaces are accepted")
	}
	if _, _, err := parseMsgArg("999999|текст"); err == nil {
		t.Error("a huge timeout is accepted")
	}
	if _, _, err := parseMsgArg("-1|текст"); err == nil {
		t.Error("a negative timeout is accepted")
	}
	if _, _, err := parseMsgArg("300|"); err == nil {
		t.Error("an empty text is accepted")
	}
	if _, _, err := parseMsgArg("300|  \t "); err == nil {
		t.Error("a blank text is accepted")
	}
	// a number without the bar is a text, not a timeout
	if tm, text, _ := parseMsgArg("42"); tm != MsgDefaultTimeout || text != "42" {
		t.Errorf("42: %d %q", tm, text)
	}
}

func TestSanitizeMsgText(t *testing.T) {
	// control characters are dropped, the line breaks stay
	got := sanitizeMsgText("строка 1\x00\x01\nстрока 2\r\n\tотступ")
	if got != "строка 1\nстрока 2\nотступ" {
		t.Errorf("sanitize: %q", got)
	}
	// the double line breaks are collapsed
	if got := sanitizeMsgText("a\n\n\nb"); got != "a\nb" {
		t.Errorf("newlines: %q", got)
	}
	// the length is bounded
	long := strings.Repeat("абв ", 400)
	if got := sanitizeMsgText(long); len([]rune(got)) > MsgMaxText+1 || !strings.HasSuffix(got, "…") {
		t.Errorf("bound: %d runes", len([]rune(got)))
	}
	// «…» stays alone when everything is cut
	if got := sanitizeMsgText("х"); got != "х" {
		t.Errorf("short: %q", got)
	}
	if got := sanitizeMsgText("\x01\x02\x03"); got != "" {
		t.Errorf("control only: %q", got)
	}
}
