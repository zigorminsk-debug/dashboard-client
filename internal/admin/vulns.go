package admin

// Контроль уязвимостей (1.0.306): «Безопасность» → «Контроль уязвимостей».
// Просьба владельца: «в мониторинг в меню безопасности сделай подраздел
// контроль уязвимостей (какие роли на серверах подняты и как они защищены
// заплатками, настройками и обновлениями. С формированием интерактивного
// отчёта по клиентам и за период».
//
// Всё — из того, что агенты уже присылают; ничего не досчитывается:
//   - роли сервера — по службам приложений (report.AppService.Kind: AD, DNS,
//     DHCP, 1С, MS SQL, PostgreSQL, IIS, Apache, RDS, RD Gateway, Kerio),
//     службам Exchange (MSExchange*), Hyper-V, общим папкам (файловый
//     сервер), включённому RDP; у записей оборудования VMware — «VMware ESXi»;
//   - защита — проверки с причинно-следственной связью «что не так → к чему
//     приведёт»: поддержка ОС (modernize.go), обновления Windows и последняя
//     установка (winupdate.go), ожидание перезагрузки, антивирус и его базы,
//     AMSI, RDP и NLA, подбор паролей из интернета, аудит входов и процессов,
//     теневые копии на файловых серверах, общие папки с записью для всех;
//   - эксплуатируемые уязвимости каталога CISA KEV (threatfeed.go),
//     добавленные за период по продуктам ролей сервера: что уже атакуют
//     в мире и закрывается ли это обновлениями на этих серверах;
//   - динамика — AgentRec.VulnHist: число критичных и важных находок по
//     дням (точка раз в день, хранится 400 дней) и инциденты периода
//     (обновления, антивирус, RDP без NLA, подбор паролей).
//
// GET /api/security/vulns?client=&days= — интерактивный отчёт (HTML, как
// «Отчёт по угрозам»: данные — JSON в странице, графики строит /vulns.js);
// GET /api/security/vulns.json — то же для страницы панели.

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// VulnPoint — точка истории находок сервера за день.
type VulnPoint struct {
	D string `json:"d"` // YYYY-MM-DD (местное время)
	C int    `json:"c"`
	W int    `json:"w"`
	S int    `json:"s,omitempty"` // ожидающих обновлений безопасности
}

const vulnHistMax = 400

// vulnRole — роль сервера и её цена компрометации.
type vulnRole struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Risk  string `json:"risk"`
	Color string `json:"color"`
}

var vulnRoles = []vulnRole{
	{"dc", "Контроллер домена", "Захват контроллера домена — это все учётные записи, серверы и ПК организации сразу: злоумышленник становится администратором всего.", "#ff4d5e"},
	{"exchange", "Почта Exchange", "Exchange опубликован в интернет: непропатченный сервер (ProxyLogon, ProxyShell) взламывали массово в первые дни после выхода эксплойта — без пароля.", "#ff7a59"},
	{"rds", "Удалённые рабочие столы (RDP)", "RDP — вход номер один для шифровальщиков: подобранный пароль → вход → шифрование всех дисков, до которых дотягивается пользователь.", "#ffb020"},
	{"rdgw", "Шлюз RD Gateway", "Шлюз смотрит в интернет: уязвимость шлюза — прямой вход во внутреннюю сеть.", "#ffc857"},
	{"web", "Веб-сервер (IIS / Apache)", "Опубликованный сайт или сервис атакуют автоматически уже в первые часы после выхода эксплойта.", "#22c3e6"},
	{"1c", "Сервер 1С", "Остановка или шифрование баз 1С — остановка учёта, отгрузок и зарплаты на дни.", "#f4d35e"},
	{"sql", "СУБД (MS SQL / PostgreSQL)", "Базы данных — главная цель шифровальщика: без защищённой копии учёт восстановить невозможно.", "#3aa0ff"},
	{"file", "Файловый сервер", "Один заражённый ПК шифрует всё, на что у его пользователя есть права записи, — за минуты.", "#a07bff"},
	{"hyperv", "Хост Hyper-V", "Один взломанный хост — все его виртуальные машины сразу, вместе с резервными копиями на нём.", "#c86bff"},
	{"esxi", "VMware ESXi", "Шифровальщики для ESXi шифруют диски всех виртуальных машин хоста одной командой.", "#7b5cff"},
	{"mail", "Почта / VPN Kerio", "Почтовый и VPN-сервер смотрит в интернет — уязвимость открывает доступ к переписке и в сеть.", "#ff8fab"},
	{"dns", "DNS / DHCP", "Подмена DNS незаметно уводит пользователей на поддельные сайты; остановка DHCP оставляет офис без сети.", "#7fe3c4"},
	{"rdslic", "Лицензирование RDS", "Без сервера лицензий терминальные сеансы перестают пускать пользователей.", "#9bc53d"},
	{"server", "Сервер", "Любой сервер без исправлений — плацдарм для перемещения злоумышленника по сети.", "#7b8ea3"},
}

func vulnRoleByID(id string) vulnRole {
	for _, r := range vulnRoles {
		if r.ID == id {
			return r
		}
	}
	return vulnRoles[len(vulnRoles)-1]
}

// vulnCheckDef — проверка защиты: что не так и к чему приведёт.
type vulnCheckDef struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Why   string `json:"why"` // причина → последствие
	Fix   string `json:"fix"`
}

var vulnChecks = []vulnCheckDef{
	{"os", "Поддержка ОС", "Система без поддержки производителя больше не получает исправлений → каждая новая уязвимость остаётся открытой навсегда → готовый эксплойт захватывает сервер.", "Планировать переход на поддерживаемую версию: «Отчёты» → «Устаревшие ОС и план модернизации»."},
	{"wu", "Обновления безопасности", "Неустановленное исправление → известная уязвимость с опубликованным эксплойтом → удалённый захват сервера без пароля.", "Страница агента → «Обновления Windows» → «🌙 Установить ночью»."},
	{"wuerr", "Центр обновления", "Проверка обновлений не работает → сервер молча перестаёт получать исправления → уязвимости копятся месяцами.", "Проверить службу «Центр обновления Windows», доступ к серверам обновлений или WSUS."},
	{"reboot", "Перезагрузка после обновлений", "Исправления установлены, но не действуют до перезагрузки → сервер по-прежнему уязвим, хотя «всё обновлено».", "Перезагрузить сервер в окно обслуживания."},
	{"av", "Антивирус", "Защита в реальном времени выключена или базы устарели → вредоносная программа запускается без помех → заражение распространяется по сети.", "Страница агента → «Удалённые действия» → «🛡 Включить защиту» / «⬇ Обновить базы»."},
	{"amsi", "AMSI (проверка скриптов)", "AMSI выключен → вредоносные скрипты PowerShell и макросы выполняются в памяти, не попадая на диск → антивирус их не видит.", "Страница агента → «Удалённые действия» → «Включить AMSI»."},
	{"rdp", "Удалённый рабочий стол", "RDP без NLA или открыт в интернет → боты круглосуточно подбирают пароли → вход злоумышленника → шифрование.", "Включить NLA («🔑 Включить NLA в RDP»), закрыть RDP из интернета (VPN), заблокировать адреса из «Чёрного списка для MikroTik»."},
	{"audit", "Аудит входов и процессов", "Аудит выключен → подбор паролей и команды шифровальщика не попадают в журнал → атаку не видно до шифрования.", "«Безопасность» → «Главные настройки» → «Аудит создания процессов»; аудит неудачных входов — командой из того же раздела."},
	{"shadows", "Теневые копии", "Нет теневых копий на файловом сервере → после ошибки пользователя или шифрования «предыдущие версии» файлов восстановить нельзя.", "Включить теневые копии томов с общими папками (расписание 2 раза в день)."},
	{"shares", "Права на общие папки", "Запись в папку разрешена всем → один заражённый ПК шифрует общие документы всей организации.", "Оставить запись только нужным группам: «Безопасность» → «Контроль действий пользователей» → общие папки."},
	{"kev", "Эксплуатируемые уязвимости (CISA KEV)", "Уязвимость уже используется в реальных атаках → для неё есть готовые инструменты → непропатченный сервер атакуют в первую очередь.", "Установить обновления; для снятых с поддержки продуктов — план замены."},
}

// VulnCheck — результат проверки сервера.
type VulnCheck struct {
	ID     string `json:"id"`
	State  string `json:"s"` // ok, warn, crit, info, unknown
	Detail string `json:"d"`
}

// VulnRoleOn — роль, поднятая на сервере.
type VulnRoleOn struct {
	ID     string `json:"id"`
	Detail string `json:"d,omitempty"` // службы, версии
}

// VulnWU — обновления сервера.
type VulnWU struct {
	Pending  int             `json:"pending"`
	Security int             `json:"security"`
	Last     string          `json:"last,omitempty"` // 02.01.2006
	Since    int             `json:"since"`          // дней с последней установки, -1 — неизвестно
	Items    []report.WUItem `json:"items,omitempty"`
	WSUS     string          `json:"wsus,omitempty"`
	Checked  string          `json:"checked,omitempty"`
}

// VulnHost — сервер в отчёте.
type VulnHost struct {
	ID       string       `json:"id"`
	Host     string       `json:"host"`
	ClientID string       `json:"cid"`
	OS       string       `json:"os,omitempty"`
	Online   bool         `json:"online"`
	Seen     time.Time    `json:"seen"`
	HW       bool         `json:"hw,omitempty"`
	Roles    []VulnRoleOn `json:"roles"`
	Checks   []VulnCheck  `json:"checks"`
	Crit     int          `json:"crit"`
	Warn     int          `json:"warn"`
	Score    int          `json:"score"`
	WU       *VulnWU      `json:"wu,omitempty"`
	KEV      []string     `json:"kev,omitempty"` // CVE за период по продуктам ролей
}

// VulnEvent — инцидент периода, связанный с защищённостью.
type VulnEvent struct {
	T     time.Time  `json:"t"`
	E     *time.Time `json:"e,omitempty"`
	Agent string     `json:"a,omitempty"`
	Host  string     `json:"h,omitempty"`
	CID   string     `json:"c,omitempty"`
	Kind  string     `json:"k"` // id проверки
	Sev   string     `json:"s"`
	Title string     `json:"ti"`
}

// VulnTrend — точка общей динамики.
type VulnTrend struct {
	D       string `json:"d"`
	Crit    int    `json:"c"`
	Warn    int    `json:"w"`
	Servers int    `json:"n"`
	Sec     int    `json:"s"`
}

// VulnKEV — уязвимость каталога, касающаяся ролей серверов.
type VulnKEV struct {
	KEVEntry
	Roles []string `json:"roles"`
	Hosts int      `json:"hosts"`
	Open  int      `json:"open"` // из них с неустановленными обновлениями безопасности или без поддержки ОС
}

type vulnReport struct {
	From      time.Time      `json:"from"`
	To        time.Time      `json:"to"`
	Days      int            `json:"days"`
	Client    string         `json:"client"`
	Generated string         `json:"generated"`
	Roles     []vulnRole     `json:"roles"`
	Checks    []vulnCheckDef `json:"checks"`
	Clients   []secRepClient `json:"clients"`
	Hosts     []VulnHost     `json:"hosts"`
	Trend     []VulnTrend    `json:"trend"`
	Events    []VulnEvent    `json:"events"`
	KEV       []VulnKEV      `json:"kev"`
	KEVSum    KEVSum         `json:"kevSum"`
	TrendFrom string         `json:"trendFrom,omitempty"` // с какого дня есть история
}

// vulnShareOpen — принципалы «все пользователи».
var vulnShareAll = []string{"everyone", "все", "authenticated users", "прошедшие проверку", "users", "пользователи", "domain users", "пользователи домена"}

func vulnOpenShares(shares []report.SecShare) []string {
	var out []string
	for _, sh := range shares {
		if strings.HasSuffix(sh.Name, "$") {
			continue
		}
		for _, u := range sh.Users {
			n := strings.ToLower(u.User)
			if i := strings.LastIndexByte(n, '\\'); i >= 0 {
				n = n[i+1:]
			}
			if u.Deny || (u.Right != "Change" && u.Right != "Full") {
				continue
			}
			hit := false
			for _, a := range vulnShareAll {
				if n == a {
					hit = true
				}
			}
			if hit {
				out = append(out, sh.Name+" ("+u.User+": "+map[string]string{"Change": "изменение", "Full": "полный доступ"}[u.Right]+")")
				break
			}
		}
	}
	return out
}

// vulnESXiLife — поддержка VMware ESXi по версии в строке продукта.
func vulnESXiLife(product string, now time.Time) (state, detail string) {
	p := strings.ToLower(product)
	i := strings.Index(p, "esxi ")
	if i < 0 {
		return "", ""
	}
	v := p[i+5:]
	type life struct{ pre, end string }
	for _, l := range []life{{"8.", "2027-10-11"}, {"7.", "2025-10-02"}, {"6.7", "2022-10-15"}, {"6.5", "2022-10-15"}, {"6.", "2020-03-12"}, {"5.", "2018-09-19"}} {
		if strings.HasPrefix(v, l.pre) {
			end, _ := time.ParseInLocation("2006-01-02", l.end, time.Local)
			left := int(end.Sub(now).Hours() / 24)
			d := end.Format("02.01.2006")
			switch {
			case left < 0:
				return "crit", "VMware ESXi " + strings.TrimSuffix(l.pre, ".") + ": общая поддержка закончилась " + d
			case left <= 365:
				return "warn", "VMware ESXi " + strings.TrimSuffix(l.pre, ".") + ": поддержка до " + d + " (" + pluralDays(left) + ")"
			}
			return "ok", "VMware ESXi " + strings.TrimSuffix(l.pre, ".") + ": поддержка до " + d
		}
	}
	return "", ""
}

// vulnHostRoles — роли сервера по данным агента.
func vulnHostRoles(rec *AgentRec) []VulnRoleOn {
	r := rec.Report
	if r == nil {
		return nil
	}
	got := map[string][]string{}
	add := func(id, d string) {
		if _, ok := got[id]; !ok {
			got[id] = nil
		}
		if d != "" {
			for _, x := range got[id] {
				if x == d {
					return
				}
			}
			got[id] = append(got[id], d)
		}
	}
	if rec.isHW() {
		if r.Hardware != nil && (r.Hardware.Source == "esxi" || strings.Contains(strings.ToLower(r.Hardware.Product), "esxi")) {
			add("esxi", r.Hardware.Product)
		}
		return vulnRolesSorted(got)
	}
	ver := func(a report.AppService) string {
		n := orDef(a.Display, a.Name)
		if a.Version != "" {
			n += " " + a.Version
		}
		return n
	}
	for _, a := range r.Apps {
		switch a.Kind {
		case "ad":
			add("dc", "Active Directory")
		case "dns", "dhcp":
			add("dns", strings.ToUpper(a.Kind))
		case "1c", "1c-rphost", "1c-ras", "1c-crserver", "1c-license", "hasp":
			add("1c", ver(a))
		case "mssql", "mssql-agent":
			add("sql", ver(a))
		case "postgres":
			add("sql", ver(a))
		case "iis", "apache":
			add("web", ver(a))
		case "rds-license":
			add("rdslic", "")
		case "rdgateway":
			add("rdgw", "")
		case "kerio", "kerio-connect", "kerio-vpn":
			add("mail", ver(a))
		}
	}
	for _, list := range [][]report.Service{r.AutoSvcs, r.StoppedSvcs} {
		for _, s := range list {
			if strings.HasPrefix(strings.ToUpper(s.Name), "MSEXCHANGE") {
				add("exchange", "Microsoft Exchange")
			}
		}
	}
	if r.HyperV != nil && len(r.HyperV.VMs) > 0 {
		add("hyperv", fmt.Sprintf("%d ВМ", len(r.HyperV.VMs)))
	}
	if rec.Sec != nil {
		n := 0
		for _, sh := range rec.Sec.Shares {
			if !strings.HasSuffix(sh.Name, "$") {
				n++
			}
		}
		if n > 0 {
			add("file", fmt.Sprintf("%d %s", n, plural(n, "общая папка", "общие папки", "общих папок")))
		}
	}
	if rdp := vulnRDP(r); rdp != nil && rdp.Enabled {
		d := "порт 3389"
		if rdp.Port != 0 && rdp.Port != 3389 {
			d = fmt.Sprintf("порт %d", rdp.Port)
		}
		add("rds", d)
	}
	return vulnRolesSorted(got)
}

func vulnRolesSorted(got map[string][]string) []VulnRoleOn {
	var out []VulnRoleOn
	for _, r := range vulnRoles {
		if d, ok := got[r.ID]; ok {
			out = append(out, VulnRoleOn{ID: r.ID, Detail: strings.Join(d, ", ")})
		}
	}
	if len(out) == 0 {
		out = []VulnRoleOn{{ID: "server"}}
	}
	return out
}

func vulnRDP(r *report.Report) *report.RdpStatus {
	if r.RDP != nil {
		return r.RDP
	}
	if r.Security != nil && r.Security.RDP != nil {
		return &report.RdpStatus{Enabled: r.Security.RDP.Enabled, NLA: r.Security.RDP.NLA, Port: r.Security.RDP.Port}
	}
	return nil
}

func plural(n int, one, few, many string) string {
	n10, n100 := n%10, n%100
	switch {
	case n10 == 1 && n100 != 11:
		return one
	case n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14):
		return few
	}
	return many
}

// vulnEval — проверки защиты сервера (под a.mu).
func vulnEval(rec *AgentRec, s Settings, now time.Time) VulnHost {
	r := rec.Report
	h := VulnHost{ID: rec.ID, Host: rec.Hostname, ClientID: rec.ClientID, Seen: rec.LastSeen, HW: rec.isHW()}
	if r == nil {
		return h
	}
	h.OS = r.OS
	if h.HW && r.Hardware != nil {
		h.OS = r.Hardware.Product
	}
	off := time.Duration(s.AgentOfflineMin) * time.Minute
	if off <= 0 {
		off = 10 * time.Minute
	}
	h.Online = now.Sub(rec.LastSeen) < off+2*time.Minute
	if h.HW {
		h.Online = rec.PollErr == "" && now.Sub(rec.LastSeen) < 2*time.Hour
	}
	h.Roles = vulnHostRoles(rec)
	has := map[string]bool{}
	for _, x := range h.Roles {
		has[x.ID] = true
	}
	add := func(id, st, d string) { h.Checks = append(h.Checks, VulnCheck{ID: id, State: st, Detail: d}) }
	if h.HW {
		if st, d := vulnESXiLife(h.OS, now); st != "" {
			add("os", st, d)
		} else if h.OS != "" {
			add("os", "info", h.OS)
		}
		vulnScore(&h)
		return h
	}
	linux := strings.Contains(strings.ToLower(r.OS), "linux")
	// ОС
	if l := agentOSLife(rec, now); l != nil {
		st := map[string]string{"expired": "crit", "soon": "warn", "ok": "ok"}[l.State]
		d := l.Product
		if l.End != "" {
			if t, err := time.Parse("2006-01-02", l.End); err == nil {
				if l.DaysLeft < 0 {
					d += ": поддержка закончилась " + t.Format("02.01.2006")
				} else {
					d += ": поддержка до " + t.Format("02.01.2006")
				}
			}
		}
		if st == "" {
			st = "info"
		}
		add("os", st, d)
	} else if r.OS != "" {
		add("os", "unknown", r.OS+": срок поддержки не определён")
	}
	if !linux {
		// обновления
		if w := r.WinUpdate; w == nil {
			add("wu", "unknown", "Агент не сообщает о Центре обновления (версия агента ниже 1.0.48 или проверка ещё не выполнялась)")
		} else {
			since := wuSinceDays(w, now)
			vw := &VulnWU{Pending: w.Pending, Security: w.Security, Since: since, WSUS: w.WSUS}
			if !w.LastInstall.IsZero() {
				vw.Last = w.LastInstall.Local().Format("02.01.2006")
			}
			if !w.CheckedAt.IsZero() {
				vw.Checked = w.CheckedAt.Local().Format("02.01.2006 15:04")
			}
			for _, it := range w.Items {
				if it.Security || it.Severity == "Critical" || it.Severity == "Important" {
					vw.Items = append(vw.Items, report.WUItem{Title: trimRunes(it.Title, 160), KB: it.KB, Severity: it.Severity, Security: it.Security})
					if len(vw.Items) >= 12 {
						break
					}
				}
			}
			h.WU = vw
			last := "последняя установка неизвестна"
			if since >= 0 {
				last = "последняя установка " + vw.Last + " (" + pluralDays(since) + " назад)"
			}
			switch {
			case w.Security > 0 && (since < 0 || since > 30):
				add("wu", "crit", fmt.Sprintf("Не установлено обновлений безопасности: %d (всего ожидают %d); %s", w.Security, w.Pending, last))
			case w.Security > 0:
				add("wu", "warn", fmt.Sprintf("Ожидают обновлений безопасности: %d (всего %d); %s", w.Security, w.Pending, last))
			case w.Pending > 0 && since >= wuDays(s):
				add("wu", "warn", fmt.Sprintf("Ожидают обновлений: %d; %s", w.Pending, last))
			default:
				d := "Все обновления установлены; " + last
				if w.Pending > 0 {
					d = fmt.Sprintf("Ожидают необязательных обновлений: %d; %s", w.Pending, last)
				}
				add("wu", "ok", d)
			}
			if w.Error != "" {
				add("wuerr", "warn", "Проверка не удаётся: "+trimRunes(w.Error, 160))
			}
		}
	}
	if r.PendingReboot {
		add("reboot", "warn", "Сервер ждёт перезагрузки, чтобы установленные исправления начали действовать")
	}
	if !linux {
		// антивирус
		lim := s.AVSigAgeDays
		if lim <= 0 {
			lim = 14
		}
		switch av := r.Antivirus; {
		case av == nil || av.Name == "":
			add("av", "unknown", "Антивирус не определён (Центр безопасности Windows на сервере не сообщает о нём)")
		case !av.Enabled || !av.RealTime:
			add("av", "crit", av.Name+": защита в реальном времени выключена")
		case av.SigAgeDay > lim:
			add("av", "warn", fmt.Sprintf("%s: базы не обновлялись %s", av.Name, pluralDays(av.SigAgeDay)))
		default:
			d := av.Name + ": защита включена"
			if av.SigAgeDay >= 0 {
				d += fmt.Sprintf(", базы — %s", map[bool]string{true: "сегодняшние", false: pluralDays(av.SigAgeDay) + " назад"}[av.SigAgeDay == 0])
			}
			add("av", "ok", d)
		}
		if am := r.AMSI; am != nil {
			if am.Enabled {
				add("amsi", "ok", fmt.Sprintf("Включён, провайдеров: %d", am.Providers))
			} else {
				add("amsi", "warn", "Выключен: скрипты PowerShell и макросы не проверяются антивирусом")
			}
		}
	}
	// RDP и подбор паролей из интернета
	att, peak := 0, 0
	if rec.Sec != nil {
		for _, x := range rec.Sec.Attackers {
			if now.Sub(x.Last) <= 7*24*time.Hour {
				att++
				if x.Peak > peak {
					peak = x.Peak
				}
			}
		}
	}
	if rdp := vulnRDP(r); rdp != nil && !linux {
		switch {
		case rdp.Enabled && !rdp.NLA:
			d := "Включён без NLA: окно входа доступно до проверки пароля"
			if att > 0 {
				d += fmt.Sprintf("; за 7 дней пароли подбирали %d %s", att, plural(att, "адрес", "адреса", "адресов"))
			}
			add("rdp", "crit", d)
		case rdp.Enabled && att > 0:
			add("rdp", "warn", fmt.Sprintf("NLA включён, но за 7 дней пароли подбирали %d %s из интернета (до %d попыток в час) — RDP открыт наружу", att, plural(att, "адрес", "адреса", "адресов"), peak))
		case rdp.Enabled:
			add("rdp", "ok", "Включён с NLA, подбора паролей из интернета за 7 дней не было")
		default:
			add("rdp", "ok", "Выключен")
		}
	} else if att > 0 {
		add("rdp", "warn", fmt.Sprintf("За 7 дней пароли подбирали %d %s из интернета", att, plural(att, "адрес", "адреса", "адресов")))
	}
	// аудит
	if sec := r.Security; sec != nil {
		var miss []string
		if sec.LogonAudit != nil && !*sec.LogonAudit {
			miss = append(miss, "неудачных входов")
		}
		procKnown := sec.Activity != nil && sec.Activity.ProcAudit != nil
		if procKnown && !(sec.Activity.Sysmon || (*sec.Activity.ProcAudit && sec.Activity.CmdLineAudit)) {
			miss = append(miss, "создания процессов с командной строкой")
		}
		switch {
		case len(miss) > 0:
			st := "warn"
			if has["dc"] {
				st = "crit"
			}
			add("audit", st, "Не ведётся аудит "+strings.Join(miss, " и "))
		case sec.LogonAudit != nil || procKnown:
			add("audit", "ok", "Аудит входов и процессов ведётся")
		}
		if has["file"] && sec.Shadows >= 0 {
			if sec.Shadows == 0 {
				add("shadows", "warn", "На сервере с общими папками нет ни одной теневой копии")
			} else {
				add("shadows", "ok", fmt.Sprintf("Теневых копий: %d", sec.Shadows))
			}
		}
	}
	if rec.Sec != nil && has["file"] {
		if open := vulnOpenShares(rec.Sec.Shares); len(open) > 0 {
			if len(open) > 4 {
				open = append(open[:4], fmt.Sprintf("и ещё %d", len(open)-4))
			}
			add("shares", "warn", "Запись для всех пользователей: "+strings.Join(open, "; "))
		} else if len(rec.Sec.Shares) > 0 {
			add("shares", "ok", "Запись — только у назначенных пользователей и групп")
		}
	}
	vulnScore(&h)
	return h
}

func vulnScore(h *VulnHost) {
	h.Crit, h.Warn = 0, 0
	for _, c := range h.Checks {
		switch c.State {
		case "crit":
			h.Crit++
		case "warn":
			h.Warn++
		}
	}
	h.Score = 100 - 25*h.Crit - 8*h.Warn
	if h.Score < 0 {
		h.Score = 0
	}
}

// vulnServer — сервер (не рабочая станция) с данными за последние 30 дней.
func vulnServer(rec *AgentRec, now time.Time) bool {
	if rec.Report == nil || now.Sub(rec.LastSeen) > 30*24*time.Hour {
		return false
	}
	if rec.isHW() {
		return rec.Report.Hardware != nil && (rec.Report.Hardware.Source == "esxi" || strings.Contains(strings.ToLower(rec.Report.Hardware.Product), "esxi"))
	}
	return rec.Source == "" && !agentIsPC(rec)
}

// vulnTrackLocked — точка истории раз в день (последнее значение дня).
func (a *App) vulnTrackLocked(rec *AgentRec, s Settings, now time.Time) {
	if !vulnServer(rec, now) || rec.Report.Partial {
		return
	}
	h := vulnEval(rec, s, now)
	p := VulnPoint{D: now.Local().Format("2006-01-02"), C: h.Crit, W: h.Warn}
	if h.WU != nil {
		p.S = h.WU.Security
	}
	if n := len(rec.VulnHist); n > 0 && rec.VulnHist[n-1].D == p.D {
		rec.VulnHist[n-1] = p
		return
	}
	rec.VulnHist = append(rec.VulnHist, p)
	if len(rec.VulnHist) > vulnHistMax {
		rec.VulnHist = rec.VulnHist[len(rec.VulnHist)-vulnHistMax:]
	}
}

// vulnKEVMatch — продукты каталога KEV, которые касаются роли.
func vulnKEVRoles(e KEVEntry, windows bool) []string {
	v, p := strings.ToLower(e.Vendor), strings.ToLower(e.Product)
	var out []string
	ms := v == "microsoft"
	if ms && strings.Contains(p, "exchange") {
		out = append(out, "exchange")
	}
	if ms && strings.Contains(p, "sql server") || v == "postgresql" {
		out = append(out, "sql")
	}
	if ms && (strings.Contains(p, "internet information services") || p == "iis") || v == "apache" && strings.Contains(p, "http server") {
		out = append(out, "web")
	}
	if ms && strings.Contains(p, "hyper-v") {
		out = append(out, "hyperv")
	}
	if ms && strings.Contains(p, "remote desktop") {
		out = append(out, "rds", "rdgw")
	}
	if ms && strings.Contains(p, "active directory") {
		out = append(out, "dc")
	}
	if strings.Contains(v, "kerio") || v == "gfi" && strings.Contains(p, "kerio") {
		out = append(out, "mail")
	}
	if v == "1c" {
		out = append(out, "1c")
	}
	if v == "vmware" && strings.Contains(p, "esxi") {
		out = append(out, "esxi")
	}
	if ms && windows && strings.Contains(p, "windows") {
		out = append(out, "windows")
	}
	return out
}

// vulnsLocked — отчёт (под a.mu).
func (a *App) vulnsLocked(days int, clientID string, now time.Time, kev []KEVEntry) vulnReport {
	s := a.data.Settings
	out := vulnReport{Days: days, Client: clientID, To: now, From: now.AddDate(0, 0, -days), Generated: now.Local().Format("02.01.2006 15:04"),
		Roles: vulnRoles, Checks: vulnChecks, Hosts: []VulnHost{}, Trend: []VulnTrend{}, Events: []VulnEvent{}, KEV: []VulnKEV{}}
	for _, c := range a.data.Clients {
		out.Clients = append(out.Clients, secRepClient{ID: c.ID, Name: c.Name})
	}
	sort.Slice(out.Clients, func(i, j int) bool {
		return strings.ToLower(out.Clients[i].Name) < strings.ToLower(out.Clients[j].Name)
	})
	var recs []*AgentRec
	for _, rec := range a.agents {
		if rec.ClientID == "" || (clientID != "" && rec.ClientID != clientID) || a.findClient(rec.ClientID) == nil || !vulnServer(rec, now) {
			continue
		}
		recs = append(recs, rec)
		out.Hosts = append(out.Hosts, vulnEval(rec, s, now))
	}
	// каталог KEV за период по ролям
	from := out.From.Format("2006-01-02")
	idx := map[string]int{}
	for hi := range out.Hosts {
		h := &out.Hosts[hi]
		roles := map[string]bool{}
		for _, r := range h.Roles {
			roles[r.ID] = true
		}
		win := !h.HW && strings.Contains(strings.ToLower(h.OS), "windows")
		open := false
		for _, c := range h.Checks {
			if (c.ID == "wu" || c.ID == "os") && (c.State == "crit" || c.State == "warn") {
				open = true
			}
		}
		for _, e := range kev {
			if e.Added < from {
				break // отсортирован по дате, новые первыми
			}
			var hit []string
			for _, r := range vulnKEVRoles(e, win) {
				if r == "windows" || roles[r] {
					hit = append(hit, r)
				}
			}
			if len(hit) == 0 {
				continue
			}
			if len(h.KEV) < 30 {
				h.KEV = append(h.KEV, e.CVE)
			}
			i, ok := idx[e.CVE]
			if !ok {
				i = len(out.KEV)
				idx[e.CVE] = i
				out.KEV = append(out.KEV, VulnKEV{KEVEntry: e})
			}
			k := &out.KEV[i]
			for _, r := range hit {
				if !strSliceHas(k.Roles, r) {
					k.Roles = append(k.Roles, r)
				}
			}
			k.Hosts++
			if open {
				k.Open++
			}
		}
		if len(h.KEV) > 0 {
			st, d := "ok", fmt.Sprintf("За период в каталоге — %d %s по продуктам этого сервера; обновления установлены", len(h.KEV), plural(len(h.KEV), "эксплуатируемая уязвимость", "эксплуатируемые уязвимости", "эксплуатируемых уязвимостей"))
			if open {
				st, d = "crit", fmt.Sprintf("За период в каталоге — %d %s по продуктам этого сервера, а исправления на нём не установлены или ОС без поддержки", len(h.KEV), plural(len(h.KEV), "эксплуатируемая уязвимость", "эксплуатируемые уязвимости", "эксплуатируемых уязвимостей"))
			}
			h.Checks = append(h.Checks, VulnCheck{ID: "kev", State: st, Detail: d})
			vulnScore(h)
		}
	}
	if len(out.KEV) > 60 {
		out.KEV = out.KEV[:60]
	}
	// динамика по истории
	first := ""
	for _, rec := range recs {
		if len(rec.VulnHist) > 0 && (first == "" || rec.VulnHist[0].D < first) {
			first = rec.VulnHist[0].D
		}
	}
	out.TrendFrom = first
	for d := 0; d <= days; d++ {
		day := out.From.AddDate(0, 0, d).Local().Format("2006-01-02")
		if first == "" || day < first {
			continue
		}
		t := VulnTrend{D: day}
		for _, rec := range recs {
			var p *VulnPoint
			for i := len(rec.VulnHist) - 1; i >= 0; i-- {
				if rec.VulnHist[i].D <= day {
					p = &rec.VulnHist[i]
					break
				}
			}
			if p == nil {
				continue
			}
			t.Servers++
			t.Crit += p.C
			t.Warn += p.W
			t.Sec += p.S
		}
		out.Trend = append(out.Trend, t)
	}
	// инциденты периода
	hostName := map[string]string{}
	for _, rec := range recs {
		hostName[rec.ID] = rec.Hostname
	}
	for _, in := range a.incidents {
		if in.Start.Before(out.From) || in.ClientID == "" || (clientID != "" && in.ClientID != clientID) {
			continue
		}
		agentID, kind := anSplitKey(in.Key)
		k := ""
		switch {
		case kind == "wu" || strings.HasPrefix(kind, "wujob:"):
			k = "wu"
		case kind == "wuerr":
			k = "wuerr"
		case kind == "av" || kind == "av-sig":
			k = "av"
		case kind == "rdp-nla" || kind == "brute":
			k = "rdp"
		}
		if k == "" {
			continue
		}
		out.Events = append(out.Events, VulnEvent{T: in.Start, E: in.End, Agent: agentID, Host: orDef(hostName[agentID], a.agentName(agentID)), CID: in.ClientID, Kind: k, Sev: in.Severity, Title: trimRunes(in.Title, 160)})
	}
	sort.Slice(out.Events, func(i, j int) bool { return out.Events[i].T.After(out.Events[j].T) })
	if len(out.Events) > 2000 {
		out.Events = out.Events[:2000]
	}
	sort.Slice(out.Hosts, func(i, j int) bool {
		if out.Hosts[i].Score != out.Hosts[j].Score {
			return out.Hosts[i].Score < out.Hosts[j].Score
		}
		return strings.ToLower(out.Hosts[i].Host) < strings.ToLower(out.Hosts[j].Host)
	})
	return out
}

func strSliceHas(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (a *App) agentName(id string) string {
	if rec := a.agents[id]; rec != nil {
		return rec.Hostname
	}
	return ""
}

func (a *App) vulnsBuild(r *http.Request) (vulnReport, *Client, docParties) {
	days := anDays(r)
	now := time.Now()
	// каталог KEV — не чаще раза в 12 часов; ждём не дольше 6 секунд
	a.refreshThreatFeeds(0, 12*time.Hour, 6*time.Second)
	_, sum, kev := a.threatSnapshot(now, days)
	clientID := strings.TrimSpace(r.URL.Query().Get("client"))
	a.mu.RLock()
	c := a.findClient(clientID)
	if c == nil {
		clientID = ""
	}
	off := a.data.Settings.ThreatFeedsOff
	out := a.vulnsLocked(days, clientID, now, kev)
	parties := a.partiesLocked(c)
	a.mu.RUnlock()
	out.KEVSum = sum
	out.KEVSum.Latest = nil
	out.KEVSum.Disabled = off
	return out, c, parties
}

// GET /api/security/vulns.json
func (a *App) apiVulnsJSON(w http.ResponseWriter, r *http.Request) {
	out, _, _ := a.vulnsBuild(r)
	writeJSON(w, out)
}

// GET /api/security/vulns — интерактивный отчёт.
func (a *App) apiVulnsReport(w http.ResponseWriter, r *http.Request) {
	out, c, parties := a.vulnsBuild(r)
	b, err := json.Marshal(out) // < > & экранируются: </script> в данных невозможен
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	scope := "все клиенты"
	if c != nil {
		scope = c.Name
	}
	data := struct {
		Period, Generated, Version, Range, Scope, Client string
		Days                                             int
		DaysOpts                                         []int
		Clients                                          []secRepClient
		JSON                                             template.JS
		Parties                                          docParties
	}{anPeriodName(out.Days), out.Generated, version.Version, out.From.Format("02.01.2006") + " — " + out.To.Format("02.01.2006"),
		scope, out.Client, out.Days, []int{7, 30, 90, 365}, out.Clients, template.JS(b), parties}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := vulnsTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}

var vulnsTmpl = template.Must(template.New("vulns").Funcs(letterFuncs).Funcs(template.FuncMap{
	"periodName": anPeriodName,
}).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Контроль уязвимостей — {{.Scope}} — {{.Period}}</title>
<link rel="icon" type="image/png" href="/favicon.png">
<link rel="stylesheet" href="/secreport.css"><link rel="stylesheet" href="/vulns.css"></head><body>
<header class="sr-hero">
  <div class="sr-bar sr-noprint">
    <div class="sr-brand"><img src="/favicon.png" alt=""><span>Zentrix <b>CSL</b></span><i>Vulnerability Control</i></div>
    <form class="sr-ctl" method="get" action="/api/security/vulns">
      <div class="sr-seg">{{range .DaysOpts}}<button type="submit" name="days" value="{{.}}" class="{{if eq . $.Days}}on{{end}}">{{periodName .}}</button>{{end}}</div>
      <select name="client" id="sr-client" class="sr-sel"><option value="">Все клиенты</option>{{range .Clients}}<option value="{{.ID}}" {{if eq .ID $.Client}}selected{{end}}>{{.Name}}</option>{{end}}</select>
      <input type="hidden" name="days" value="{{.Days}}" id="sr-days">
      <button type="button" class="sr-btn" id="nm-print">Печать / PDF</button>
    </form>
  </div>
  <div class="sr-hero-in">
    <div class="sr-title">
      <div class="sr-kicker">Интерактивный отчёт · защищённость серверов</div>
      <h1>Контроль уязвимостей</h1>
      <div class="sr-sub">{{.Scope}} · {{.Period}} · {{.Range}}</div>
    </div>
    <div class="sr-parties">{{partiesHead .Parties (print "сформирован " .Generated)}}</div>
  </div>
  <div class="sr-kpis" id="sr-kpis"></div>
</header>
<main class="sr-page">
  <div id="sr-root"><div class="sr-loading">Проверяем серверы…</div></div>
  {{reportFoot}}
</main>
<script type="application/json" id="nm-vu-data">{{.JSON}}</script>
<script src="/vulns.js"></script>
<script src="/print.js"></script>
</body></html>`))
