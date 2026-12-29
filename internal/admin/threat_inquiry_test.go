package admin

import (
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Факты расследования агента (1.0.289) идут в текст тревоги отдельными
// строками; limitThreats держит их размер в пределах.
func TestThreatMessageInquiry(t *testing.T) {
	f := report.ThreatFinding{Key: "stops:x", Kind: "ransomware", Sev: "warning", Title: "Остановлены службы", Detail: "Veeam",
		Verdict: "Признаков взлома не найдено: штатное завершение сеанса", Facts: []string{`Сеанс _1c707c2e9: RL\kirilo, RDP с 178.120.56.94`, "Новых служб за сутки нет"}}
	msg := threatMessage(f)
	if !strings.Contains(msg, "\n\n🔎 Автоматическое расследование агента: Признаков взлома не найдено") || !strings.Contains(msg, "\n• Новых служб за сутки нет") {
		t.Fatalf("msg:\n%s", msg)
	}
	if strings.Contains(threatMessage(report.ThreatFinding{Kind: "tamper", Title: "x"}), "расследование") {
		t.Fatal("без фактов блока быть не должно")
	}
	big := f
	big.Facts = nil
	for i := 0; i < 40; i++ {
		big.Facts = append(big.Facts, strings.Repeat("я", 500))
	}
	out := limitThreats([]report.ThreatFinding{big})
	if len(out[0].Facts) != 20 || len([]rune(out[0].Facts[0])) > 301 {
		t.Fatalf("limit: %d %d", len(out[0].Facts), len([]rune(out[0].Facts[0])))
	}
	if n := len([]rune(threatInquiryText(out[0]))); n > 3200 {
		t.Fatalf("слишком длинно: %d", n)
	}
}
