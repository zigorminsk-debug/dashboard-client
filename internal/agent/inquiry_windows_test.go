//go:build windows

package agent

import (
	"strings"
	"testing"
	"time"
)

// Скрипт расследования (только чтение) реально выполняется штатным Windows
// PowerShell сборочной машины: без синтаксических ошибок доходит до маркера
// END, отвечает о запрошенной службе и теневых копиях, а вывод разбирается
// buildInquiry без паники.
func TestInquireOSRuns(t *testing.T) {
	for _, bad := range []string{" ?? ", "&&", "||"} {
		if strings.Contains(psInquiry, bad) {
			t.Fatalf("psInquiry: %q не поддерживается PowerShell 5.1", bad)
		}
	}
	now := time.Now().UTC()
	q := inqQuery{At: now, Services: []string{"EventLog", "Служба'; Remove-Item x #"}, LUIDs: []string{"3e7", "bad;id"}, IPs: []string{"8.8.8.8", "1.2.3.4; x"}}
	raw := inquireOS(q)
	if raw == nil || !raw.Done {
		t.Fatalf("скрипт не дошёл до END: %+v", raw)
	}
	var svc, vss bool
	for _, l := range raw.Lines {
		switch l.Tag {
		case "SVC":
			if strings.EqualFold(l.M["n"], "EventLog") {
				svc = true
			}
		case "VSS":
			vss = true
		}
	}
	if !svc || !vss {
		t.Fatalf("нет SVC EventLog (%v) или VSS (%v): %+v", svc, vss, raw.Lines)
	}
	facts, verdict, _ := buildInquiry(q, raw, nil, &threatState{}, now)
	t.Logf("вывод: %s; фактов: %d", verdict, len(facts))
	if verdict == "" || len(facts) == 0 {
		t.Fatal("пустой результат расследования")
	}
}
