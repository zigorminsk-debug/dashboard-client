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
//
// 1.0.287: «необходимо добавить данные обслуживающей организации чтобы все
// акты и заключения оформлялись с учётом исполнитель клиент». В шапке —
// стороны документа: сверху «Клиент», под ним «Исполнитель» (обслуживающая
// организация из карточки клиента; пусто — Настройки → «Учёт времени и
// акт» или «О программе»). Данные разработчика (Группа компаний
// «Компьютерная безопасность», адрес, контакты) — продолжением строки
// подвала о круглосуточном мониторинге.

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

// reportFootDev — продолжение строки подвала: разработчик Zentrix CSL (= DEV).
func reportFootDev() string {
	s := reportSender
	return s.Group + ", " + s.Address + ", тел. " + s.Phone + " · " + s.Email + " · " + s.Site
}

// ProviderInfo — обслуживающая организация (исполнитель) клиента, 1.0.287:
// карточка клиента → «Обслуживающая организация (исполнитель)».
type ProviderInfo struct {
	Name    string `json:"name,omitempty"`    // кратко: CSL.BY
	Legal   string `json:"legal,omitempty"`   // юридическое лицо: ООО «…»
	UNP     string `json:"unp,omitempty"`     // УНП / ИНН
	Address string `json:"address,omitempty"` // юридический адрес
	Phone   string `json:"phone,omitempty"`
	Email   string `json:"email,omitempty"`
	Site    string `json:"site,omitempty"`
	Bank    string `json:"bank,omitempty"`   // р/с, банк, БИК
	Signer  string `json:"signer,omitempty"` // должность и Ф.И.О. подписанта
}

func (p *ProviderInfo) clean() {
	for _, f := range []*string{&p.Name, &p.Legal, &p.UNP, &p.Address, &p.Phone, &p.Email, &p.Site, &p.Bank, &p.Signer} {
		*f = strings.TrimSpace(*f)
		if r := []rune(*f); len(r) > 300 {
			*f = string(r[:300])
		}
	}
}

func (p ProviderInfo) empty() bool { return p.Name == "" && p.Legal == "" }

// Title — как организация называется в документе: юр. лицо, иначе кратко.
func (p ProviderInfo) Title() string {
	if p.Legal != "" {
		if p.Name != "" && !strings.Contains(p.Legal, p.Name) {
			return p.Legal + " (" + p.Name + ")"
		}
		return p.Legal
	}
	return p.Name
}

// devProvider — исполнитель по умолчанию: разработчик из «О программе».
func devProvider() ProviderInfo {
	s := reportSender
	return ProviderInfo{Name: s.Name, Legal: s.Group, Address: s.Address, Phone: s.Phone, Email: s.Email, Site: s.Site}
}

// providerLocked — исполнитель документов клиента: из его карточки; пусто —
// «Организация-исполнитель» из Настроек (только название) или «О программе».
func (a *App) providerLocked(c *Client) ProviderInfo { return providerFor(c, a.data.Settings) }

func providerFor(c *Client, s Settings) ProviderInfo {
	if c != nil && c.Provider != nil && !c.Provider.empty() {
		return *c.Provider
	}
	if n := strings.TrimSpace(s.OrgName); n != "" && n != reportSender.Name {
		return ProviderInfo{Name: n}
	}
	return devProvider()
}

// providerLines — исполнитель строками (письмо о температуре: слева над «Исх. №»).
func providerLines(p ProviderInfo) template.HTML {
	esc := template.HTMLEscapeString
	var b strings.Builder
	b.WriteString(`<div style="font-weight:700;font-size:15px;color:#13915f">` + esc(p.Title()) + `</div>`)
	if p.UNP != "" {
		b.WriteString(`<div>УНП ` + esc(p.UNP) + `</div>`)
	}
	if p.Address != "" {
		b.WriteString(`<div>` + esc(p.Address) + `</div>`)
	}
	var cs []string
	if p.Phone != "" {
		cs = append(cs, "тел. "+p.Phone)
	}
	for _, v := range []string{p.Email, p.Site} {
		if v != "" {
			cs = append(cs, v)
		}
	}
	if len(cs) > 0 {
		b.WriteString(`<div>` + esc(strings.Join(cs, " · ")) + `</div>`)
	}
	return template.HTML(b.String())
}

// partyClient — заказчик в шапке документа.
type partyClient struct{ Name, Legal, Address, Contract string }

// docParties — стороны документа: Client == nil — сводный документ по всем клиентам.
type docParties struct {
	Client   *partyClient
	Provider ProviderInfo
}

// partiesLocked — стороны документа клиента c (nil — сводный документ).
func (a *App) partiesLocked(c *Client) docParties { return partiesFor(c, a.data.Settings) }

func partiesFor(c *Client, s Settings) docParties {
	p := docParties{Provider: providerFor(c, s)}
	if c != nil {
		p.Client = &partyClient{Name: c.Name, Legal: strings.TrimSpace(c.LegalName), Address: strings.TrimSpace(c.Address),
			Contract: strings.TrimSpace(c.Contract)}
	}
	return p
}

// partiesHTML — блок «Клиент» над «Исполнителем». right — прижат вправо
// (шапки отчётов, вместо прежнего бланка отправителя); иначе — на всю
// ширину слева (пояснительная записка).
func partiesHTML(p docParties, made string, right bool) template.HTML {
	esc := template.HTMLEscapeString
	var b strings.Builder
	if right {
		b.WriteString(`<div class="nm-parties" style="float:right;text-align:right;max-width:46%;font:11.5px/1.45 'Segoe UI',Arial,sans-serif;color:#44546a;margin:0 0 10px 24px">`)
	} else {
		b.WriteString(`<div class="nm-parties" style="font:12.5px/1.5 'Segoe UI',Arial,sans-serif;color:#1d2733;margin:0 0 14px">`)
	}
	lbl := `<div style="font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;color:#6b7a8c">`
	party := func(label, title string, lines []string, accent bool) {
		color := "#1d2733"
		if accent {
			color = "#13915f"
		}
		b.WriteString(`<div class="nm-party" style="margin-bottom:8px">` + lbl + esc(label) + `</div>`)
		b.WriteString(`<div style="font-weight:700;font-size:14px;color:` + color + `">` + esc(title) + `</div>`)
		for _, l := range lines {
			if l != "" {
				b.WriteString(`<div>` + esc(l) + `</div>`)
			}
		}
		b.WriteString(`</div>`)
	}
	if c := p.Client; c != nil {
		t := c.Name
		if c.Legal != "" && c.Legal != c.Name {
			t = c.Legal
		}
		var lines []string
		if t != c.Name {
			lines = append(lines, c.Name)
		}
		lines = append(lines, c.Address)
		if c.Contract != "" {
			lines = append(lines, "Договор обслуживания "+c.Contract)
		}
		party("Клиент", t, lines, false)
	}
	pr := p.Provider
	var contacts []string
	if pr.Phone != "" {
		contacts = append(contacts, "тел. "+pr.Phone)
	}
	for _, v := range []string{pr.Email, pr.Site} {
		if v != "" {
			contacts = append(contacts, v)
		}
	}
	unp := ""
	if pr.UNP != "" {
		unp = "УНП " + pr.UNP
	}
	party("Исполнитель — обслуживающая организация", pr.Title(), []string{unp, pr.Address, strings.Join(contacts, " · "), pr.Bank}, true)
	if made != "" {
		b.WriteString(`<div style="color:#6b7a8c">` + esc(made) + `</div>`)
	}
	b.WriteString(`</div>`)
	return template.HTML(b.String())
}

// partiesHead — шапка отчёта: стороны справа вверху.
func partiesHead(p docParties, made string) template.HTML { return partiesHTML(p, made, true) }

// partiesBlock — стороны на всю ширину (пояснительная записка к счёту).
func partiesBlock(p docParties) template.HTML { return partiesHTML(p, "", false) }

// reportFoot — подвал: строка о круглосуточном мониторинге и, её
// продолжением, разработчик Zentrix CSL (Группа компаний, адрес, контакты).
func reportFoot() template.HTML {
	t := template.HTMLEscapeString(strings.TrimSuffix(reportFootText, "Zentrix CSL."))
	return template.HTML(`<div class="nm-rfoot" style="clear:both;margin-top:28px;padding-top:8px;border-top:1px solid #d8e0e9;font:12px/1.5 'Segoe UI',Arial,sans-serif;color:#44546a">` +
		t + `<b>Zentrix CSL.</b> ` + template.HTMLEscapeString(reportFootDev()) + `</div>`)
}

// letterFuncs — функции бланка для html/template отчётов.
var letterFuncs = template.FuncMap{"reportFoot": reportFoot, "partiesHead": partiesHead, "partiesBlock": partiesBlock,
	"providerLines": providerLines}
