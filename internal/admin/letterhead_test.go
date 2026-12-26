package admin

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// checkLetterhead — в отчёте есть бланк отправителя («О программе») и подвал
// о круглосуточном мониторинге, а старой подписи «Версия …» в подвале нет.
func checkLetterhead(t *testing.T, name, body string) {
	t.Helper()
	for _, want := range []string{`class="nm-sender"`, reportSender.Name, reportSender.Group, reportSender.Address,
		reportSender.Phone, reportSender.Email, `class="nm-rfoot"`,
		"Информация получена в результате круглосуточного мониторинга программным комплексом <b>Zentrix CSL.</b>"} {
		if !strings.Contains(body, want) {
			t.Errorf("%s: нет %q", name, want)
		}
	}
	if strings.Contains(body, "Модели деталей — из последних данных") {
		t.Errorf("%s: старый подвал", name)
	}
}

// Данные отправителя — те же, что в «О программе» (web/app.js, const DEV).
func TestLetterheadMatchesAbout(t *testing.T) {
	src, err := os.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(src)
	i := strings.Index(js, "const DEV = {")
	if i < 0 {
		t.Fatal("нет const DEV в app.js")
	}
	dev := js[i : i+strings.Index(js[i:], "\n};")]
	s := reportSender
	for _, v := range []string{"name: '" + s.Name + "'", "group: '" + s.Group + "'", "address: '" + s.Address + "'",
		"phone: '" + s.Phone + "'", "email: '" + s.Email + "'", "site: 'https://" + s.Site + "'"} {
		if !strings.Contains(dev, v) {
			t.Errorf("бланк расходится с «О программе»: в DEV нет %s", v)
		}
	}
	// подвал отчётов, собираемых в браузере, — тот же текст
	if !strings.Contains(js, strings.TrimSuffix(reportFootText, "Zentrix CSL.")+"<b>Zentrix CSL.</b>") {
		t.Error("docFoot в app.js расходится с reportFootText")
	}
	// все отчёты браузера: клиент, узел, журнал инцидентов, разбор заражения
	if n := len(regexp.MustCompile(`docSender\('', (true|false)\)`).FindAllString(js, -1)); n < 4 {
		t.Errorf("бланк в отчётах браузера: %d из 4", n)
	}
	if n := len(regexp.MustCompile(`docFoot\((true|false)\)`).FindAllString(js, -1)); n < 4 {
		t.Errorf("подвал в отчётах браузера: %d из 4", n)
	}
}

// Каждый печатный отчёт и документ панели подключает бланк и подвал.
func TestAllReportsHaveLetterhead(t *testing.T) {
	for _, f := range []string{"analytics.go", "analytics_equip.go", "analytics_room.go", "inventory_report.go", "isp.go",
		"modernize.go", "monthly.go", "works.go", "eventsreport.go", "trafficreport.go", "useract.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, "reportFoot") {
			t.Errorf("%s: нет подвала reportFoot", f)
		}
		if f != "analytics_room.go" && !strings.Contains(s, "senderHead") {
			t.Errorf("%s: нет бланка senderHead", f)
		}
		if f == "analytics_room.go" && !strings.Contains(s, "{{senderLines}}") {
			t.Errorf("%s: в письме нет отправителя", f)
		}
		if strings.Contains(s, "Zentrix CSL {{.Version}}") {
			t.Errorf("%s: старая подпись «Zentrix CSL версия» в подвале", f)
		}
	}
	if h := string(senderHead("сформирован 01.12.2026 10:00")); !strings.Contains(h, "сформирован 01.12.2026 10:00") || !strings.Contains(h, "info@csl.by") {
		t.Fatalf("senderHead: %s", h)
	}
}
