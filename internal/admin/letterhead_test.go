package admin

import (
	"html/template"
	"os"
	"regexp"
	"strings"
	"testing"
)

// checkLetterhead — в отчёте есть исполнитель (по умолчанию — «О программе»)
// и подвал о круглосуточном мониторинге с продолжением — данными
// разработчика, а старой подписи «Версия …» в подвале нет.
func checkLetterhead(t *testing.T, name, body string) {
	t.Helper()
	for _, want := range []string{`class="nm-rfoot"`,
		"Информация получена в результате круглосуточного мониторинга программным комплексом <b>Zentrix CSL.</b> " +
			template.HTMLEscapeString(reportFootDev())} {
		if !strings.Contains(body, want) {
			t.Errorf("%s: нет %q", name, want)
		}
	}
	if !strings.Contains(body, `class="nm-parties"`) && !strings.Contains(body, `class="nm-sender"`) {
		t.Errorf("%s: нет шапки с исполнителем", name)
	}
	if strings.Contains(body, `class="nm-parties"`) && !strings.Contains(body, "Исполнитель") {
		t.Errorf("%s: в шапке нет «Исполнитель»", name)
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
	if !strings.Contains(js, strings.TrimSuffix(reportFootText, "Zentrix CSL.")+"<b>Zentrix CSL.</b> ' +") ||
		!strings.Contains(js, "${d.group}, ${d.address}, тел. ${d.phone} · ${d.email} · ") {
		t.Error("docFoot в app.js расходится с reportFoot (строка о мониторинге + разработчик)")
	}
	// все отчёты браузера: клиент, узел, журнал инцидентов, разбор заражения
	if n := len(regexp.MustCompile(`(\$\{|\+ )docParties\(`).FindAllString(js, -1)); n < 4 {
		t.Errorf("шапка «Клиент / Исполнитель» в отчётах браузера: %d из 4", n)
	}
	if n := len(regexp.MustCompile(`docFoot\((true|false)\)`).FindAllString(js, -1)); n < 4 {
		t.Errorf("подвал в отчётах браузера: %d из 4", n)
	}
}

// Каждый печатный отчёт и документ панели подключает бланк и подвал.
func TestAllReportsHaveLetterhead(t *testing.T) {
	for _, f := range []string{"analytics.go", "analytics_equip.go", "analytics_room.go", "inventory_report.go", "isp.go",
		"modernize.go", "monthly.go", "works.go", "eventsreport.go", "trafficreport.go", "useract.go", "secreport.go", "presentation.go", "vulns.go", "netguard.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if !strings.Contains(s, "reportFoot") {
			t.Errorf("%s: нет подвала reportFoot", f)
		}
		if f != "analytics_room.go" && !strings.Contains(s, "partiesHead") && !strings.Contains(s, "partiesBlock") {
			t.Errorf("%s: нет шапки partiesHead / partiesBlock", f)
		}
		if f == "analytics_room.go" && !strings.Contains(s, "{{providerLines .Provider}}") {
			t.Errorf("%s: в письме нет исполнителя", f)
		}
		if strings.Contains(s, "Zentrix CSL {{.Version}}") {
			t.Errorf("%s: старая подпись «Zentrix CSL версия» в подвале", f)
		}
	}
	if h := string(partiesHead(partiesFor(nil, Settings{}), "сформирован 01.12.2026 10:00")); !strings.Contains(h, "сформирован 01.12.2026 10:00") || !strings.Contains(h, "info@csl.by") ||
		strings.Contains(h, "Клиент") {
		t.Fatalf("partiesHead сводного документа: %s", h)
	}
}

// Исполнитель из карточки клиента: «Клиент» над «Исполнителем», без карточки —
// Настройки → «Организация-исполнитель», затем «О программе».
func TestDocParties(t *testing.T) {
	c := &Client{ID: "c1", Name: "Белгруз", LegalName: "ОАО «Белгруз»", Address: "г. Минск, ул. Тест, 1", Contract: "№ 5 от 01.02.2026"}
	h := string(partiesHead(partiesFor(c, Settings{}), ""))
	ci, pi := strings.Index(h, "Клиент"), strings.Index(h, "Исполнитель")
	if ci < 0 || pi < 0 || ci > pi {
		t.Fatalf("клиент должен быть над исполнителем: %s", h)
	}
	for _, want := range []string{"ОАО «Белгруз»", "Договор обслуживания № 5 от 01.02.2026", reportSender.Group} {
		if !strings.Contains(h, template.HTMLEscapeString(want)) {
			t.Errorf("нет %q: %s", want, h)
		}
	}
	if p := providerFor(c, Settings{OrgName: "ООО «Сервис»"}); p.Title() != "ООО «Сервис»" {
		t.Errorf("по умолчанию из Настроек: %+v", p)
	}
	c.Provider = &ProviderInfo{Name: "ITS", Legal: "ООО «ИТ-Сервис плюс»", UNP: "191000001", Signer: "Директор Петров П. П.", Address: "<b>адрес</b>"}
	p := providerFor(c, Settings{OrgName: "ООО «Сервис»"})
	if p.Title() != "ООО «ИТ-Сервис плюс» (ITS)" {
		t.Errorf("Title: %q", p.Title())
	}
	h = string(partiesBlock(partiesFor(c, Settings{})))
	if !strings.Contains(h, "УНП 191000001") || strings.Contains(h, "<b>адрес</b>") || !strings.Contains(h, "&lt;b&gt;адрес&lt;/b&gt;") {
		t.Errorf("исполнитель из карточки (с экранированием): %s", h)
	}
}
