package admin

// Презентация для потенциальных клиентов (1.0.305), кнопка «Презентация» в
// меню. Просьба владельца: «на основании текущих событий формирование
// сводного отчета для презентации потенциальным клиентам чтобы все текущие
// клиенты были переименованы в рандомные названия, снабди презентацию
// красочными описаниями об угрозах и инцидентах, отказе ПО и оборудования…
// не забудь про нашу контактную информацию и разработчика на титульном листе
// и внизу каждого листа мелким шрифтом».
//
// Обезличивание — на сервере, до отправки в браузер:
//   - названия клиентов заменяются случайными вымышленными («ООО «Северный
//     Вектор»») — при каждом открытии новые, совпадение с настоящим клиентом
//     исключено;
//   - имена серверов, IP, домены, логины, тексты тревог в презентацию НЕ
//     попадают вовсе: сервер называется ролью по имени («контроллер домена»,
//     «сервер 1С», «хост виртуализации», иначе «сервер»), событие — видом
//     проблемы (anKindOfLocked) и временем; красочные описания видов —
//     постоянные тексты в /present.js;
//   - из логинов, которые подбирали злоумышленники, — только общеизвестные
//     (administrator, admin, user…), личные не показываются; страны атак —
//     только из кэша (geo.go).
//
// Цифры — только из журнала инцидентов (как рейтинг, anCountable) и текущего
// состава мониторинга; ничего не досчитывается.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"math/rand"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// prGroup — раздел презентации по виду проблемы (anKindOfLocked).
func prGroup(kind string) string {
	switch kind {
	case "security", "threats", "av":
		return "security"
	case "hwdisk", "hwdiskw", "raidvolw", "raidvol", "raidbat", "raidwt", "raidctl", "raidtasks", "hwblind", "smarttrend",
		"ssdwear", "smart", "disktemp", "room", "cpuerr", "memerr", "sel", "psu", "fan", "hwsensor", "ups", "evtdisk":
		return "hardware"
	case "backup", "sqlbackup":
		return "backup"
	case "offline", "hwoffline", "hostdown", "esxidown", "hvdown", "hyperv", "isp", "snmp", "svccheck", "datastore", "hwconn":
		return "avail"
	case "services", "events", "apps", "updates", "software", "mem", "cpu", "diskspace", "forecast", "snapshot", "cert":
		return "software"
	}
	return "other"
}

var prGroups = []struct{ ID, Title string }{
	{"security", "Угрозы и инциденты безопасности"},
	{"hardware", "Отказы оборудования"},
	{"software", "Сбои ПО и ресурсов"},
	{"backup", "Резервное копирование"},
	{"avail", "Доступность и сеть"},
	{"other", "Прочее"},
}

// prRole — роль сервера по имени и данным (без самого имени).
func prRole(rec *AgentRec) string {
	if rec == nil {
		return "сервер"
	}
	if rec.isHW() {
		src := ""
		if rec.Report != nil && rec.Report.Hardware != nil {
			src = rec.Report.Hardware.Source
		}
		if src == "esxi" || src == "vcenter" {
			return "хост виртуализации VMware"
		}
		return "физический сервер"
	}
	n := strings.ToUpper(rec.Hostname)
	has := func(ws ...string) bool {
		for _, w := range ws {
			if strings.Contains(n, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("DC", "AD0", "AD1", "AD-", "-AD"):
		return "контроллер домена"
	case has("1C", "1С"):
		return "сервер 1С"
	case has("SQL", "DB"):
		return "сервер баз данных"
	case has("RDP", "TS0", "TS1", "TERM", "-TS"):
		return "терминальный сервер"
	case has("FS", "FILE", "NAS", "STOR"):
		return "файловый сервер"
	case has("MAIL", "EXCH", "SMTP"):
		return "почтовый сервер"
	case has("BACK", "VEEAM", "VINCHIN", "BKP"):
		return "сервер резервного копирования"
	case has("HV", "HYPER", "ESX", "VM"):
		return "хост виртуализации"
	case has("WEB", "SITE", "WWW"):
		return "веб-сервер"
	case has("GW", "VPN", "FW", "IDECO", "ROUTER"):
		return "шлюз"
	}
	if agentIsPC(rec) {
		return "рабочая станция"
	}
	return "сервер"
}

// prHostRole — роль узла (сайт, роутер, камера…) по типу.
func prHostRole(h *Host) string {
	if h == nil {
		return "сетевой узел"
	}
	switch h.Kind {
	case "router":
		return "маршрутизатор"
	case "switch":
		return "коммутатор"
	case "nas":
		return "сетевое хранилище"
	case "camera":
		return "видеокамера"
	case "server":
		return "сервер"
	case "pc":
		return "рабочая станция"
	}
	return "сетевой узел"
}

// случайные вымышленные названия организаций
var (
	prForms = []string{"ООО", "ООО", "ООО", "ОАО", "ЗАО", "ЧУП", "ЧТУП", "УП"}
	prWords = []string{"Северный", "Восточный", "Западный", "Южный", "Центральный", "Первый", "Новый", "Объединённый",
		"Балтийский", "Полесский", "Озёрный", "Лесной", "Речной", "Белый", "Серебряный", "Золотой", "Янтарный", "Гранитный",
		"Кедровый", "Дубовый", "Липовый", "Звёздный", "Солнечный", "Агро", "Техно", "Строй", "Мед", "Трансп", "Логист",
		"Энерго", "Инвест", "Пром", "Фарм", "Торг", "Эко", "Нео", "Макси", "Альт", "Вита", "Прайм"}
	prNouns = []string{"Вектор", "Альянс", "Ресурс", "Горизонт", "Стандарт", "Капитал", "Партнёр", "Маршрут", "Проект",
		"Континент", "Импульс", "Квадрат", "Меридиан", "Ориентир", "Потенциал", "Профиль", "Регион", "Союз", "Терминал",
		"Формат", "Центр", "Элемент", "Эталон", "Пульс", "Мост", "Берег", "Край", "Дом", "Двор", "Сервис", "Групп",
		"Систем", "Холдинг", "Трейд", "Логистик", "Фуд", "Медикал", "Девелопмент", "Консалт", "Агро"}
	prSectors = []string{"логистика", "производство", "торговля", "медицина", "строительство", "финансы", "образование",
		"агрокомплекс", "дистрибуция", "услуги", "IT-аутсорсинг", "фармацевтика", "транспорт", "гостиничный бизнес"}
)

// prNames — n разных вымышленных названий, не совпадающих с real.
func prNames(rng *rand.Rand, n int, real map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for tries := 0; len(out) < n && tries < n*200+1000; tries++ {
		w, nn := prWords[rng.Intn(len(prWords))], prNouns[rng.Intn(len(prNouns))]
		var core string
		switch {
		case strings.HasSuffix(w, "й") || strings.HasSuffix(w, "ый") || strings.HasSuffix(w, "ий"):
			core = w + " " + nn
		default: // Агро, Техно… — слитно: «ТехноВектор»
			core = w + nn
		}
		name := prForms[rng.Intn(len(prForms))] + " «" + core + "»"
		key := strings.ToLower(core)
		if seen[key] || real[key] {
			continue
		}
		seen[key] = true
		out = append(out, name)
	}
	for len(out) < n { // словарь исчерпан — нумеруем
		out = append(out, "Организация "+strconv.Itoa(len(out)+1))
	}
	return out
}

// prGeneric — общеизвестные логины, которые можно показать (личные — нет).
var prGeneric = map[string]bool{"administrator": true, "admin": true, "администратор": true, "user": true, "user1": true,
	"test": true, "test1": true, "guest": true, "sa": true, "root": true, "backup": true, "scanner": true, "support": true,
	"1c": true, "1с": true, "buh": true, "manager": true, "operator": true, "office": true, "server": true, "adm": true,
	"pos": true, "kassa": true, "demo": true, "temp": true, "sql": true, "postgres": true, "ftp": true, "rdp": true,
	"remote": true, "director": true, "reception": true, "secretary": true, "accounting": true, "service": true}

type prKind struct {
	ID    string  `json:"id"`
	Title string  `json:"title"`
	N     int     `json:"n"`
	Crit  int     `json:"crit"`
	Orgs  int     `json:"orgs"`
	Hours float64 `json:"hours"`
}

type prGroupRow struct {
	ID    string   `json:"id"`
	Title string   `json:"title"`
	N     int      `json:"n"`
	Crit  int      `json:"crit"`
	Orgs  int      `json:"orgs"`
	Hours float64  `json:"hours"`
	Kinds []prKind `json:"kinds"`
}

type prBucket struct {
	Label string         `json:"label"`
	By    map[string]int `json:"by"`
}

type prOrg struct {
	Name    string         `json:"name"`
	Sector  string         `json:"sector"`
	Servers int            `json:"servers"`
	PCs     int            `json:"pcs"`
	N       int            `json:"n"`
	Crit    int            `json:"crit"`
	By      map[string]int `json:"by"`
}

type prCase struct {
	Group  string  `json:"group"`
	Kind   string  `json:"kind"`
	Title  string  `json:"title"`
	Org    string  `json:"org"`
	Sector string  `json:"sector"`
	Role   string  `json:"role"`
	Sev    string  `json:"sev"`
	When   string  `json:"when"` // «14 ноября, 03:12»
	Night  bool    `json:"night"`
	AckMin float64 `json:"ack"` // -1 — не подтверждалось
	DurMin float64 `json:"dur"` // -1 — продолжается
}

type prReact struct {
	Acked     int       `json:"acked"`
	Total     int       `json:"total"`
	MedianAck float64   `json:"medianAck"` // минут
	MedianFix float64   `json:"medianFix"` // минут до устранения
	Night     int       `json:"night"`     // инцидентов ночью и в выходные
	Buckets   []anCount `json:"buckets"`   // распределение времени реакции
}

type prSec struct {
	Attackers int       `json:"attackers"`
	MaxPeak   int       `json:"maxPeak"`
	Countries []anCount `json:"countries"`
	Logins    []anCount `json:"logins"`
	Events    int       `json:"events"` // записей журнала безопасности «важно/критично» (30 дней)
}

type presentation struct {
	Days   int    `json:"days"`
	Period string `json:"period"`
	// KindDesc — описания детальных видов (угрозы безопасности по категориям).
	KindDesc  map[string]string `json:"kindDesc,omitempty"`
	Range     string            `json:"range"`
	Generated string            `json:"generated"`
	Orgs      int               `json:"orgs"`
	Servers   int               `json:"servers"`
	PCs       int               `json:"pcs"`
	HW        int               `json:"hw"`
	VMs       int               `json:"vms"`
	Hosts     int               `json:"hosts"`
	Total     int               `json:"total"`
	Crit      int               `json:"crit"`
	Hours     int               `json:"hours"` // часов круглосуточного наблюдения за период (days × 24)
	Groups    []prGroupRow      `json:"groups"`
	Timeline  []prBucket        `json:"timeline"`
	OrgRows   []prOrg           `json:"orgRows"`
	Cases     []prCase          `json:"cases"`
	React     prReact           `json:"react"`
	Sec       prSec             `json:"sec"`
	Provider  ProviderInfo      `json:"provider"`
	Dev       senderInfo        `json:"dev"`
	Foot      string            `json:"foot"`
	// 1.0.306: обстановка на момент выгрузки, контроль уязвимостей,
	// инвентаризация и модернизация (presentation_extra.go)
	Threat prThreat `json:"threat"`
	Vuln   prVuln   `json:"vuln"`
	Inv    prInv    `json:"inv"`
	// Net (1.0.309): контроль локальной сети — только числа, без имён,
	// адресов, учётных записей и названий папок.
	Net prNet `json:"net"`
	// Seed (1.0.307): зерно вымышленных названий — кнопка «⬇ HTML» скачивает
	// ту же презентацию (те же названия); в сам файл не попадает.
	Seed string `json:"seed,omitempty"`
	// File: автономный HTML-файл для клиента (кнопки скачивания нет), Logo —
	// логотип data:-адресом (файл не обращается к серверу панели).
	File bool   `json:"file,omitempty"`
	Logo string `json:"logo,omitempty"`
	// orgName: клиент → вымышленное название (в страницу не попадает)
	orgName map[string]string
}

var prMonthsGen = []string{"января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября", "октября", "ноября", "декабря"}

func prMedian(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	m := len(s) / 2
	if len(s)%2 == 1 {
		return round1(s[m])
	}
	return round1((s[m-1] + s[m]) / 2)
}

// presentationLocked — обезличенная сводка за days дней (a.mu).
// ips — атакующие адреса (для стран из кэша; в страницу не попадают).
func (a *App) presentationLocked(days int, now time.Time, rng *rand.Rand) (p presentation, ips []string) {
	from := now.AddDate(0, 0, -days)
	p = presentation{Days: days, Period: anPeriodName(days), Range: from.Format("02.01.2006") + " — " + now.Format("02.01.2006"),
		Generated: now.Format("02.01.2006"), Hours: days * 24, Provider: providerFor(nil, a.data.Settings), Dev: reportSender,
		Foot: reportFootText}
	// вымышленные названия
	real := map[string]bool{}
	for _, c := range a.data.Clients {
		real[strings.ToLower(c.Name)] = true
		for _, f := range prForms {
			real[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(c.Name, f)))] = true
		}
		real[strings.ToLower(strings.Trim(c.Name, "«»\" "))] = true
	}
	clients := append([]*Client(nil), a.data.Clients...)
	rng.Shuffle(len(clients), func(i, j int) { clients[i], clients[j] = clients[j], clients[i] })
	names := prNames(rng, len(clients), real)
	orgs := map[string]*prOrg{}
	var orgOrder []*prOrg
	for i, c := range clients {
		o := &prOrg{Name: names[i], Sector: prSectors[rng.Intn(len(prSectors))], By: map[string]int{}}
		orgs[c.ID] = o
		if p.orgName == nil {
			p.orgName = map[string]string{}
		}
		p.orgName[c.ID] = names[i]
		orgOrder = append(orgOrder, o)
		p.Hosts += len(c.Hosts)
	}
	p.Orgs = len(clients)
	for _, rec := range a.agents {
		o := orgs[rec.ClientID]
		if o == nil {
			continue
		}
		switch {
		case rec.isHW():
			p.HW++
			if rec.Report != nil && rec.Report.Hardware != nil {
				p.VMs += len(rec.Report.Hardware.VMs)
			}
		case agentIsPC(rec):
			p.PCs++
			o.PCs++
		default:
			p.Servers++
			o.Servers++
		}
	}
	// разделы и виды
	type gacc struct {
		row   *prGroupRow
		kinds map[string]*prKind
		korgs map[string]map[string]bool
		orgs  map[string]bool
	}
	groups := map[string]*gacc{}
	for _, g := range prGroups {
		groups[g.ID] = &gacc{row: &prGroupRow{ID: g.ID, Title: g.Title}, kinds: map[string]*prKind{}, korgs: map[string]map[string]bool{}, orgs: map[string]bool{}}
	}
	buckets := anBuckets(from, now, days)
	if days > 62 && days <= 200 { // 3–6 месяцев — по неделям
		buckets = nil
		d := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, from.Location())
		for ; d.Before(now); d = d.AddDate(0, 0, 7) {
			buckets = append(buckets, anBucket{T: d.Unix(), Label: d.Format("02.01")})
		}
	}
	p.Timeline = make([]prBucket, len(buckets))
	for i, b := range buckets {
		p.Timeline[i] = prBucket{Label: b.Label, By: map[string]int{}}
	}
	var acks, fixes []float64
	var cands []prCase
	type caseKey struct{ org, kind string }
	for _, in := range a.incidents {
		if !anCountable(in) || in.Start.Before(from) || !in.Start.Before(now) {
			continue
		}
		o := orgs[in.ClientID]
		if o == nil {
			continue
		}
		kid, ktitle := a.anKindOfLocked(in.Key, in.Title)
		gid := prGroup(kid)
		if gid == "security" {
			// угрозы — подробнее: подбор паролей, новые администраторы,
			// шифровальщик и т. д. (как в отчёте по угрозам)
			if _, kind := anSplitKey(in.Key); secCatOfKind(kind) != "" {
				if c := secCatByID(secCatOfKind(kind)); c != nil {
					kid, ktitle = "sec:"+c.ID, c.Title
					if p.KindDesc == nil {
						p.KindDesc = map[string]string{}
					}
					p.KindDesc[kid] = c.Desc
				}
			}
		}
		g := groups[gid]
		h := anOverlapH(in, from, now)
		p.Total++
		g.row.N++
		g.row.Hours += h
		g.orgs[in.ClientID] = true
		k := g.kinds[kid]
		if k == nil {
			k = &prKind{ID: kid, Title: ktitle}
			g.kinds[kid] = k
			g.korgs[kid] = map[string]bool{}
		}
		k.N++
		k.Hours += h
		g.korgs[kid][in.ClientID] = true
		crit := in.Severity == "critical"
		if crit {
			p.Crit++
			g.row.Crit++
			k.Crit++
			o.Crit++
		}
		o.N++
		o.By[gid]++
		if i := anBucketIdx(buckets, in.Start); i >= 0 {
			p.Timeline[i].By[gid]++
		}
		ack, dur := -1.0, -1.0
		if in.AckedAt != nil && !in.AckedAt.Before(in.Start) {
			ack = in.AckedAt.Sub(in.Start).Minutes()
			acks = append(acks, ack)
		}
		if in.End != nil && !in.End.Before(in.Start) {
			dur = in.End.Sub(in.Start).Minutes()
			fixes = append(fixes, dur)
		}
		lt := in.Start.Local()
		night := lt.Hour() < 8 || lt.Hour() >= 20 || lt.Weekday() == time.Saturday || lt.Weekday() == time.Sunday
		if night {
			p.React.Night++
		}
		role := "сервер"
		if in.AgentID != "" {
			role = prRole(a.agents[in.AgentID])
		} else if in.HostID != "" {
			_, hh := a.findHostLocked(in.HostID)
			role = prHostRole(hh)
		}
		cands = append(cands, prCase{Group: gid, Kind: kid, Title: ktitle, Org: o.Name, Sector: o.Sector, Role: role, Sev: in.Severity,
			When: fmt.Sprintf("%d %s, %s", lt.Day(), prMonthsGen[lt.Month()-1], lt.Format("15:04")), Night: night,
			AckMin: round1(ack), DurMin: round1(dur)})
	}
	for _, gdef := range prGroups {
		g := groups[gdef.ID]
		if g.row.N == 0 {
			continue
		}
		g.row.Orgs = len(g.orgs)
		g.row.Hours = round1(g.row.Hours)
		for id, k := range g.kinds {
			k.Orgs = len(g.korgs[id])
			k.Hours = round1(k.Hours)
			g.row.Kinds = append(g.row.Kinds, *k)
		}
		sort.Slice(g.row.Kinds, func(i, j int) bool {
			x, y := g.row.Kinds[i], g.row.Kinds[j]
			if x.N != y.N {
				return x.N > y.N
			}
			return x.Title < y.Title
		})
		p.Groups = append(p.Groups, *g.row)
	}
	// примеры: по разделу до 4 — сначала критичные, разные организации и виды
	sort.SliceStable(cands, func(i, j int) bool {
		x, y := cands[i], cands[j]
		if (x.Sev == "critical") != (y.Sev == "critical") {
			return x.Sev == "critical"
		}
		if (x.AckMin >= 0) != (y.AckMin >= 0) {
			return x.AckMin >= 0
		}
		return x.Night && !y.Night
	})
	used := map[caseKey]bool{}
	perGroup := map[string]int{}
	usedKind := map[string]int{}
	for pass := 0; pass < 2; pass++ {
		for _, c := range cands {
			if perGroup[c.Group] >= 4 || used[caseKey{c.Org, c.Kind}] || (pass == 0 && usedKind[c.Kind] > 0) {
				continue
			}
			used[caseKey{c.Org, c.Kind}] = true
			usedKind[c.Kind]++
			perGroup[c.Group]++
			p.Cases = append(p.Cases, c)
		}
	}
	// реакция
	p.React.Total, p.React.Acked = p.Total, len(acks)
	p.React.MedianAck, p.React.MedianFix = prMedian(acks), prMedian(fixes)
	for _, b := range []struct{ t string }{{"до 5 мин"}, {"5–15 мин"}, {"15–60 мин"}, {"1–4 ч"}, {"более 4 ч"}} {
		p.React.Buckets = append(p.React.Buckets, anCount{Title: b.t})
	}
	for _, v := range acks {
		for i, mx := range []float64{5, 15, 60, 240, 1e18} {
			if v <= mx {
				p.React.Buckets[i].N++
				break
			}
		}
	}
	// организации — от самых насыщенных событиями (имена уже вымышленные)
	sort.SliceStable(orgOrder, func(i, j int) bool { return orgOrder[i].N > orgOrder[j].N })
	for _, o := range orgOrder {
		p.OrgRows = append(p.OrgRows, *o)
	}
	if len(p.OrgRows) > 12 {
		p.OrgRows = p.OrgRows[:12]
	}
	// безопасность: атаки подбора паролей
	s := a.data.Settings
	own := a.ownAddressesLocked()
	seen := map[string]bool{}
	logins := map[string]int{}
	for _, rec := range a.agents {
		if orgs[rec.ClientID] == nil || rec.Sec == nil {
			continue
		}
		for _, n := range rec.Sec.Journal {
			if (n.Sev == "warning" || n.Sev == "critical") && !n.Time.Before(from) {
				p.Sec.Events++
			}
		}
		if a.secOffFor(rec.ClientID, s) {
			continue
		}
		for _, x := range rec.Sec.Attackers {
			ip := canonIP(x.IP)
			if ip == "" || x.Last.Before(from) || own[ip] != "" || matchIgnored(ip, s.SecIgnoreIPs) {
				continue
			}
			seen[ip] = true
			if x.Peak > p.Sec.MaxPeak {
				p.Sec.MaxPeak = x.Peak
			}
			for _, u := range x.Users {
				u = strings.ToLower(strings.TrimSpace(u))
				if i := strings.LastIndexAny(u, `\@`); i >= 0 { // DOMAIN\user, user@domain — без домена
					if strings.Contains(u, "@") {
						u = u[:strings.Index(u, "@")]
					} else {
						u = u[i+1:]
					}
				}
				if prGeneric[u] {
					logins[u]++
				}
			}
		}
	}
	p.Sec.Attackers = len(seen)
	for u, n := range logins {
		p.Sec.Logins = append(p.Sec.Logins, anCount{ID: u, Title: u, N: n})
	}
	sort.Slice(p.Sec.Logins, func(i, j int) bool {
		if p.Sec.Logins[i].N != p.Sec.Logins[j].N {
			return p.Sec.Logins[i].N > p.Sec.Logins[j].N
		}
		return p.Sec.Logins[i].Title < p.Sec.Logins[j].Title
	})
	if len(p.Sec.Logins) > 8 {
		p.Sec.Logins = p.Sec.Logins[:8]
	}
	for ip := range seen {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return p, ips
}

func (a *App) apiPresentation(w http.ResponseWriter, r *http.Request) {
	days := anDays(r)
	if r.URL.Query().Get("days") == "" && r.URL.Query().Get("period") == "" {
		days = 90
	}
	// обстановка с угрозами — на момент выгрузки: ленты не старше 30 минут,
	// каталог KEV — 12 часов; ждём не дольше 8 секунд, иначе — последние
	// полученные данные с их датой (threatfeed.go)
	a.refreshThreatFeeds(30*time.Minute, 12*time.Hour, 8*time.Second)
	now := time.Now()
	// зерно названий: из адреса (скачивание открытой презентации) или новое
	seed, err := strconv.ParseInt(r.URL.Query().Get("seed"), 10, 64)
	if err != nil || seed <= 0 {
		seed = now.UnixNano() & (1<<62 - 1)
	}
	download := r.URL.Query().Get("download") == "1"
	rng := rand.New(rand.NewSource(seed))
	_, _, kev := a.threatSnapshot(now, 30)
	a.mu.RLock()
	p, ips := a.presentationLocked(days, now, rng)
	a.presentationExtrasLocked(&p, p.orgName, days, now, kev)
	off := a.data.Settings.ThreatFeedsOff
	a.mu.RUnlock()
	p.Threat = a.presentationThreat(now, off)
	// страны атакующих адресов — из кэша (geoMu); сами адреса в страницу не идут
	cc := map[string]int{}
	for _, ip := range ips {
		if c := a.geoCachedCountry(ip, now); c != "" {
			cc[c]++
		}
	}
	for c, n := range cc {
		p.Sec.Countries = append(p.Sec.Countries, anCount{ID: c, Title: c, N: n})
	}
	sort.Slice(p.Sec.Countries, func(i, j int) bool {
		if p.Sec.Countries[i].N != p.Sec.Countries[j].N {
			return p.Sec.Countries[i].N > p.Sec.Countries[j].N
		}
		return p.Sec.Countries[i].Title < p.Sec.Countries[j].Title
	})
	if len(p.Sec.Countries) > 8 {
		p.Sec.Countries = p.Sec.Countries[:8]
	}
	if download {
		a.presentationFile(w, p)
		return
	}
	p.Seed = strconv.FormatInt(seed, 10)
	b, err := json.Marshal(p) // < > & экранируются: </script> в данных невозможен
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	data := struct {
		Period, Version string
		JSON            template.JS
		Parties         docParties
	}{p.Period, version.Version, template.JS(b), docParties{Provider: p.Provider}}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := presentationTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}

// Слайды строит /present.js из JSON; без JavaScript видна шапка с
// исполнителем и подвал (бланк — как у всех документов).
var presentationTmpl = template.Must(template.New("pr").Funcs(letterFuncs).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Zentrix CSL — мониторинг и защита ИТ-инфраструктуры</title>
<link rel="icon" type="image/png" href="/favicon.png">
<link rel="stylesheet" href="/present.css"></head><body>
<div id="pr-deck" class="pr-deck"></div>
<div class="pr-nojs" id="pr-nojs">{{partiesHead .Parties ""}}{{reportFoot}}</div>
<script type="application/json" id="nm-pr-data">{{.JSON}}</script>
<script src="/present.js"></script>
<script src="/print.js"></script>
</body></html>`))

// presentationFile — та же интерактивная презентация одним HTML-файлом для
// клиента (1.0.307): стили, код слайдов, данные и логотип — внутри файла.
// Файл ничего не загружает из сети и не обращается к панели: собственная
// Content-Security-Policy разрешает только свой скрипт (по хешу SHA-256),
// встроенные стили и картинки data:. Ссылки сносок открываются по щелчку.
func (a *App) presentationFile(w http.ResponseWriter, p presentation) {
	css, err1 := presentFileRead("web/present.css")
	js, err2 := presentFileRead("web/present.js")
	if err1 != nil || err2 != nil {
		http.Error(w, "нет файлов презентации", 500)
		return
	}
	// Переводы строк — только LF (исправление 1.0.308). Сборка на
	// Windows-раннере получает файлы с CRLF, а браузер при разборе HTML
	// заменяет CRLF на LF и только потом считает хеш скрипта: хеш в CSP не
	// совпадал, код блокировался — вместо презентации чёрный экран.
	js, css = prNormalizeNL(js), prNormalizeNL(css)
	// код и стили из программы; проверка — на случай будущих правок
	if bytes.Contains(bytes.ToLower(js), []byte("</script")) || bytes.Contains(bytes.ToLower(css), []byte("</style")) {
		http.Error(w, "present.js / present.css: недопустимый текст", 500)
		return
	}
	p.Seed, p.File = "", true
	p.Logo = "data:image/png;base64," + base64.StdEncoding.EncodeToString(favicon)
	b, err := json.Marshal(p)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	sum := sha256.Sum256(js)
	data := struct {
		Version string
		JSON    template.JS
		JS      template.JS
		CSS     template.CSS
		CSP     string
		Logo    template.URL
		Parties docParties
	}{version.Version, template.JS(b), template.JS(js), template.CSS(css),
		"default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'",
		template.URL(p.Logo), docParties{Provider: p.Provider}}
	name := "Zentrix-CSL-presentation-" + time.Now().Format("2006-01-02") + ".html"
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"; filename*=UTF-8''`+url.PathEscape("Zentrix CSL — презентация "+time.Now().Format("02.01.2006")+".html"))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err := presentationFileTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}

// presentFileRead — файлы презентации из программы (в тесте подменяется).
var presentFileRead = func(name string) ([]byte, error) { return fs.ReadFile(webFS, name) }

// prNormalizeNL: CRLF и одиночный CR → LF, как делает HTML-парсер браузера
// перед вычислением хеша встроенного скрипта.
func prNormalizeNL(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(b, []byte("\r"), []byte("\n"))
}

var presentationFileTmpl = template.Must(template.New("prf").Funcs(letterFuncs).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{{.CSP}}">
<meta name="referrer" content="no-referrer">
<meta name="generator" content="Zentrix CSL, версия {{.Version}}">
<title>Zentrix CSL — мониторинг и защита ИТ-инфраструктуры</title>
<link rel="icon" type="image/png" href="{{.Logo}}">
<style>{{.CSS}}</style></head><body>
<div id="pr-deck" class="pr-deck"></div>
<div class="pr-nojs" id="pr-nojs">{{partiesHead .Parties ""}}{{reportFoot}}</div>
<script type="application/json" id="nm-pr-data">{{.JSON}}</script>
<script>{{.JS}}</script>
</body></html>`))
