package admin

// Бланк отправителя и подвал всех печатных отчётов и документов (1.0.282).
// Владелец: «в шапку необходимо добавить данные об организации из
// о программе кто отправитель и внизу … Информация получена в результате
// круглосуточного мониторинга программным комплексом Zentrix CSL — это
// вносить во все отчеты и заказы».
//
// Данные отправителя — те же, что в «О программе» → «Разработчик»
// (web/app.js, const DEV); тест TestLetterheadMatchesAbout не даёт им
// разойтись. Бланк и подвал — со встроенными стилями: шаблоны отчётов
// разные, а выглядеть одинаково должны везде (и в письме по почте).

import (
	"html/template"
	"strings"
)

type senderInfo struct {
	Name, Group, Address, Phone, Email, Site string
}

// reportSender — отправитель отчётов (= DEV из web/app.js).
var reportSender = senderInfo{
	Name:    "CSL.BY",
	Group:   "Группа компаний «Компьютерная безопасность»",
	Address: "г. Минск, ул. Фабрициуса, 9",
	Phone:   "+375 29 337 14 12",
	Email:   "info@csl.by",
	Site:    "csl.by",
}

// reportFootText — подвал каждого отчёта и документа (без HTML — для тестов и писем).
const reportFootText = "Информация получена в результате круглосуточного мониторинга программным комплексом Zentrix CSL."

// senderHead — блок отправителя в правом верхнем углу; made — «сформирован
// 26.12.2026 21:49» (пусто — без строки). Во flex-шапке шаблонов float не
// действует, в простых отчётах (журнал, трафик) блок прижимается вправо.
func senderHead(made string) template.HTML {
	var b strings.Builder
	b.WriteString(`<div class="nm-sender" style="float:right;text-align:right;font:11.5px/1.45 'Segoe UI',Arial,sans-serif;color:#44546a;margin:0 0 10px 24px">`)
	b.WriteString(string(senderLines()))
	if made != "" {
		esc := template.HTMLEscapeString
		b.WriteString(`<div style="margin-top:4px;color:#6b7a8c">` + esc(made) + `</div>`)
	}
	b.WriteString(`</div>`)
	return template.HTML(b.String())
}

// senderLines — строки отправителя (имя, группа, адрес, контакты), каждая — блоком;
// в письме о температуре они стоят слева над «Исх. №».
func senderLines() template.HTML {
	s := reportSender
	esc := template.HTMLEscapeString
	return template.HTML(`<div style="font-weight:700;font-size:15px;color:#13915f">` + esc(s.Name) + `</div>` +
		`<div>` + esc(s.Group) + `</div><div>` + esc(s.Address) + `</div>` +
		`<div>тел. ` + esc(s.Phone) + ` · ` + esc(s.Email) + ` · ` + esc(s.Site) + `</div>`)
}

// reportFoot — подвал: строка о круглосуточном мониторинге.
func reportFoot() template.HTML {
	t := template.HTMLEscapeString(strings.TrimSuffix(reportFootText, "Zentrix CSL."))
	return template.HTML(`<div class="nm-rfoot" style="clear:both;margin-top:28px;padding-top:8px;border-top:1px solid #d8e0e9;font:12px/1.5 'Segoe UI',Arial,sans-serif;color:#44546a">` +
		t + `<b>Zentrix CSL.</b></div>`)
}

// letterFuncs — функции бланка для html/template отчётов.
var letterFuncs = template.FuncMap{"senderHead": senderHead, "senderLines": senderLines, "reportFoot": reportFoot,
	"senderName": func() string { return reportSender.Name }}
