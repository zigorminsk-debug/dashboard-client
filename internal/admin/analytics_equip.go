package admin

// Пояснительная записка к счёту на оборудование (1.0.279, до 1.0.287 — «выписка»): по активным тревогам —
// организация, сервер (модель и серийный номер — для подбора совместимой
// детали), что заказать, модель детали, причина (уведомление) и пояснение,
// почему заказ необходим. Модель детали берётся из последнего отчёта:
// диски, контроллеры и батареи кэша — из опроса оборудования (ESXi,
// iDRAC / iLO, SSH), диски Windows — из отчёта агента, ИБП — из SNMP / USB.
//
// В выписку попадают только тревоги, которые означают замену или покупку:
// отказ или предсказанный отказ диска, износ SSD, деградация массива без
// известного отказавшего диска, батарея кэша RAID, неисправный контроллер,
// блок питания, вентилятор, модуль памяти, батарея ИБП и перегрев в
// серверной (охлаждение). Принятые кнопкой «✅ ОК» не попадают.

import (
	"encoding/csv"
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

type anEquip struct {
	Urgency     string    `json:"urgency"` // crit | high | plan
	ClientID    string    `json:"clientId"`
	Client      string    `json:"client"`
	AgentID     string    `json:"agentId,omitempty"`
	Server      string    `json:"server"`
	ServerModel string    `json:"serverModel,omitempty"`
	Item        string    `json:"item"`
	Model       string    `json:"model"`
	Detail      string    `json:"detail,omitempty"`
	Qty         int       `json:"qty"`
	Reason      string    `json:"reason"`
	Why         string    `json:"why"`
	Since       time.Time `json:"since"`
	Repeats     int       `json:"repeats,omitempty"` // инцидентов с этим ключом за 90 дней
	Key         string    `json:"-"`
}

var anUrgencyRank = map[string]int{"crit": 0, "high": 1, "plan": 2}
var anUrgencyText = map[string]string{"crit": "немедленно", "high": "срочно (1–2 недели)", "plan": "плановая замена"}

func anSize(b uint64) string {
	switch {
	case b == 0:
		return ""
	case b >= 1e12:
		return fmt.Sprintf("%.1f ТБ", float64(b)/1e12)
	default:
		return fmt.Sprintf("%.0f ГБ", float64(b)/1e9)
	}
}

func anJoin(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, ", ")
}

// anServerModel — модель и серийный номер сервера из отчёта.
func anServerModel(rec *AgentRec) string {
	if rec == nil || rec.Report == nil {
		return ""
	}
	r := rec.Report
	vendor, model, serial := r.Manufacturer, r.Model, r.Serial
	if x := r.Hardware; x != nil {
		vendor, model, serial = firstNonEmpty(x.Vendor, vendor), firstNonEmpty(x.ModelOrBoard(), model), firstNonEmpty(x.Serial, serial)
	}
	s := strings.TrimSpace(vendor + " " + model)
	if strings.HasPrefix(strings.ToLower(model), strings.ToLower(vendor)) && vendor != "" {
		s = model
	}
	if serial != "" {
		s = anJoin(s, "S/N "+serial)
	}
	return s
}

func anDiskItem(media string) string {
	switch strings.ToUpper(media) {
	case "SSD":
		return "SSD-накопитель"
	case "HDD":
		return "Жёсткий диск (HDD)"
	}
	return "Диск"
}

// anCommonDiskModel — самая частая модель дисков сервера (для массива без
// известного отказавшего диска).
func anCommonDiskModel(x *report.Hardware) (string, string, uint64) {
	cnt := map[string]int{}
	var best string
	var media string
	var size uint64
	for _, d := range x.Disks {
		if d.Model == "" {
			continue
		}
		cnt[d.Model]++
		if cnt[d.Model] > cnt[best] {
			best, media, size = d.Model, d.Media, d.Size
		}
	}
	return best, media, size
}

// equipmentLocked — позиции выписки (a.mu); clientID "" — все организации.
func (a *App) equipmentLocked(clientID string, now time.Time) []anEquip {
	repeats := map[string]int{}
	since90 := now.AddDate(0, 0, -90)
	for _, in := range a.incidents {
		if in.Start.After(since90) && in.Closed != "approved" {
			repeats[in.Key]++
		}
	}
	var out []anEquip
	seen := map[string]bool{}
	add := func(e anEquip) {
		dk := e.ClientID + "|" + e.AgentID + "|" + e.Item + "|" + e.Model + "|" + e.Detail
		if seen[dk] {
			return
		}
		seen[dk] = true
		if e.Qty == 0 {
			e.Qty = 1
		}
		e.Repeats = repeats[e.Key]
		out = append(out, e)
	}
	// тревоги дисков сервера: массив без отказавшего диска добавляется, только
	// если по диску отдельной тревоги нет
	diskAlert := map[string]bool{}
	for _, al := range a.alerts {
		if al.Active && !al.Approved {
			if id, kind := anSplitKey(al.Key); id != "" && (strings.HasPrefix(kind, "raid:disk:") || strings.HasPrefix(kind, "raid:diskw:")) {
				diskAlert[id] = true
			}
		}
	}
	roomDone := map[string]bool{}
	for _, al := range a.alerts {
		if !al.Active || al.Approved || al.ClientID == "" || (clientID != "" && al.ClientID != clientID) {
			continue
		}
		c := a.findClient(al.ClientID)
		if c == nil {
			continue
		}
		agentID, kind := anSplitKey(al.Key)
		rec := a.agents[agentID]
		e := anEquip{ClientID: c.ID, Client: c.Name, AgentID: agentID, Reason: anTitle(al.Title), Since: al.Since, Key: al.Key}
		if rec != nil {
			e.Server = rec.Hostname
			e.ServerModel = anServerModel(rec)
		}
		var x *report.Hardware
		if rec != nil && rec.Report != nil {
			x = rec.Report.Hardware
		}
		crit := al.Severity == "critical"
		switch {
		case strings.HasPrefix(kind, "raid:disk:") || strings.HasPrefix(kind, "raid:diskw:"):
			id := strings.TrimPrefix(strings.TrimPrefix(kind, "raid:diskw:"), "raid:disk:")
			var d *report.HWDisk
			if x != nil {
				for i := range x.Disks {
					if x.Disks[i].ID == id {
						d = &x.Disks[i]
					}
				}
			}
			e.Item = "Диск"
			if d != nil {
				e.Item = anDiskItem(d.Media)
				e.Model = d.Model
				e.Detail = anJoin(anSize(d.Size), d.Media, orDef(d.Slot, d.Name), anIf(d.Serial != "", "заменяемый S/N "+d.Serial))
			}
			if e.Model == "" && x != nil {
				m, _, sz := anCommonDiskModel(x)
				e.Model = anIf(m != "", m+" (как у остальных дисков сервера)")
				if e.Detail == "" {
					e.Detail = anSize(sz)
				}
			}
			switch {
			case crit:
				e.Urgency = "crit"
				e.Why = "Диск отказал. RAID-массив работает без избыточности: отказ ещё одного диска — потеря данных и остановка сервера со всеми службами и виртуальными машинами. Замену нужно сделать немедленно; рекомендуем держать в запасе диск той же модели (hot spare)."
			case d != nil && d.LifeLeft >= 0 && d.LifeLeft <= 10 && !d.Predicted:
				e.Urgency = "plan"
				e.Why = fmt.Sprintf("Ресурс записи SSD почти исчерпан (осталось %d%%). После исчерпания SSD переходит в режим «только чтение» или отказывает. Плановая замена выполняется без простоя.", d.LifeLeft)
			default:
				e.Urgency = "high"
				e.Why = "Диск сам предсказывает отказ (S.M.A.R.T. / Predictive Failure) или контроллер сообщает о неисправности. Замена до отказа выполняется без простоя и без риска для массива; после отказа — восстановление массива под нагрузкой и риск потери данных."
			}
			add(e)
		case strings.HasPrefix(kind, "raid:vol:"):
			if diskAlert[agentID] || x == nil {
				continue
			}
			m, media, sz := anCommonDiskModel(x)
			e.Item, e.Urgency = anDiskItem(media)+" для восстановления массива", "crit"
			e.Model = anIf(m != "", m+" (как у остальных дисков массива)")
			e.Detail = anSize(sz)
			e.Why = "RAID-массив деградирован: один из дисков отсутствует или отказал, массив работает без избыточности. Следующий отказ — потеря данных. Нужен диск на замену и восстановление массива."
			add(e)
		case strings.HasPrefix(kind, "raid:bat:"):
			id := strings.TrimPrefix(kind, "raid:bat:")
			e.Item, e.Urgency = "Батарея (конденсатор) кэша RAID-контроллера", "high"
			if x != nil {
				for _, ct := range x.Controllers {
					if ct.ID == id {
						e.Model = anJoin(ct.Battery, anIf(ct.Model != "", "для контроллера "+ct.Model))
						e.Detail = anJoin(anIf(ct.BatHealthPct > 0, fmt.Sprintf("ёмкость %d%% от новой", ct.BatHealthPct)), anIf(ct.BatChargePct > 0, fmt.Sprintf("заряд %d%%", ct.BatChargePct)))
					}
				}
			}
			e.Why = "Без исправной батареи контроллер отключает кэш записи: запись на массив становится в разы медленнее (1С, SQL и виртуальные машины тормозят), а при пропадании питания данные из кэша могут потеряться. Батарея — расходный элемент со сроком службы 3–5 лет."
			add(e)
		case strings.HasPrefix(kind, "raid:ctl:"):
			id := strings.TrimPrefix(kind, "raid:ctl:")
			e.Item, e.Urgency = "RAID-контроллер (замена после диагностики)", "crit"
			if x != nil {
				for _, ct := range x.Controllers {
					if ct.ID == id {
						e.Model = anJoin(ct.Model, anIf(ct.Firmware != "", "прошивка "+ct.Firmware))
					}
				}
			}
			e.Why = "Контроллер сообщает об аварии. Через него работают все диски сервера: отказ контроллера останавливает сервер целиком. Нужна диагностика (журнал контроллера, прошивка) и, если неисправность подтвердится, замена той же модели — иначе массив может не подняться."
			add(e)
		case strings.HasPrefix(kind, "psu:"):
			e.Item, e.Urgency = "Блок питания сервера", "high"
			e.Model = anIf(e.ServerModel != "", "совместимый с сервером "+e.ServerModel)
			if strings.HasPrefix(kind, "psu:gone:") {
				e.Detail = strings.TrimPrefix(kind, "psu:gone:")
			}
			e.Why = "Сервер работает на одном блоке питания без резерва. Отказ оставшегося блока — внезапное выключение сервера со всеми службами и виртуальными машинами и риск повреждения баз данных."
			add(e)
		case strings.HasPrefix(kind, "fan:drop:"):
			e.Item, e.Urgency = "Вентилятор сервера", "plan"
			e.Model = anIf(e.ServerModel != "", "для сервера "+e.ServerModel)
			e.Detail = strings.TrimPrefix(kind, "fan:drop:")
			e.Why = "Обороты вентилятора заметно упали — изнашивается подшипник. При остановке вентилятора процессоры и диски перегреваются, сервер снижает производительность и аварийно выключается."
			add(e)
		case strings.HasPrefix(kind, "hwsensor:") && x != nil:
			id := strings.TrimPrefix(kind, "hwsensor:")
			for _, sn := range x.Sensors {
				if sn.ID != id {
					continue
				}
				switch sn.Kind {
				case "fan":
					e.Item, e.Urgency = "Вентилятор сервера", "high"
					e.Why = "Датчик вентилятора сообщает о неисправности. Без охлаждения процессоры и диски перегреваются, сервер аварийно выключается."
				case "memory":
					e.Item, e.Urgency = "Модуль оперативной памяти", "high"
					e.Why = "Датчик памяти сообщает о неисправности модуля. Неисправная память приводит к внезапным перезагрузкам (BSOD) и порче данных в базах 1С и SQL."
				case "power":
					e.Item, e.Urgency = "Блок питания сервера", "high"
					e.Why = "Датчик питания сообщает о неисправности блока питания. Сервер работает без резерва — следующий отказ выключит его."
				default:
					continue
				}
				e.Model = anIf(e.ServerModel != "", "для сервера "+e.ServerModel)
				e.Detail = sn.Name
				add(e)
			}
		case strings.HasPrefix(kind, "ecc:mem") || kind == "ecc:fatal" || strings.HasPrefix(kind, "sel:mem"):
			e.Item, e.Urgency = "Модуль оперативной памяти", "high"
			e.Model = anIf(e.ServerModel != "", "для сервера "+e.ServerModel+" (номер слота — в журнале iDRAC / iLO)")
			e.Why = "Исправленные ошибки памяти — ранний признак неисправного модуля. Без замены они переходят в неисправимые: внезапные перезагрузки (BSOD) и порча данных в базах 1С и SQL."
			if crit {
				e.Urgency = "crit"
			}
			add(e)
		case strings.HasPrefix(kind, "smart:") && rec != nil && rec.Report != nil:
			rest := strings.TrimPrefix(kind, "smart:")
			trendKey := ""
			for _, p := range []string{"trendx:", "trend:", "wear:"} {
				if strings.HasPrefix(rest, p) {
					trendKey = strings.TrimPrefix(rest, p)
				}
			}
			var pd *report.PhysDisk
			for i := range rec.Report.PhysDisks {
				p := &rec.Report.PhysDisks[i]
				if trendKey == "" && p.Name+p.Serial == rest || trendKey != "" && (strings.TrimSpace(p.Serial) == trendKey || strings.TrimSpace(p.Name) == trendKey) {
					pd = p
				}
			}
			// тренд диска за RAID-контроллером: ключ — серийный номер или ID (disktrend.go diskSamples)
			var hd *report.HWDisk
			if pd == nil && trendKey != "" && x != nil {
				for i := range x.Disks {
					if d := &x.Disks[i]; strings.TrimSpace(d.Serial) == trendKey || d.Serial == "" && d.ID == trendKey {
						hd = d
					}
				}
			}
			if pd == nil && hd == nil && trendKey != "" {
				for _, t := range rec.DiskTrends {
					if t.Key == trendKey {
						e.Model = t.Name
						e.Detail = anIf(t.Serial != "", "заменяемый S/N "+t.Serial)
					}
				}
				if e.Model == "" {
					e.Model = trendKey
				}
			}
			e.Item = "Диск"
			if pd != nil {
				e.Item = anDiskItem(pd.Media)
				e.Model = pd.Name
				e.Detail = anJoin(anSize(pd.Size), pd.Bus, anIf(pd.Serial != "", "заменяемый S/N "+pd.Serial),
					anIf(pd.PowerOnHours > 0, fmt.Sprintf("наработка %d ч", pd.PowerOnHours)))
			} else if hd != nil {
				e.Item = anDiskItem(hd.Media)
				e.Model = hd.Model
				e.Detail = anJoin(anSize(hd.Size), hd.Media, orDef(hd.Slot, hd.Name), anIf(hd.Serial != "", "заменяемый S/N "+hd.Serial))
			}
			switch {
			case strings.HasPrefix(rest, "wear:"):
				e.Urgency = "plan"
				e.Why = "Ресурс записи SSD заканчивается. После исчерпания SSD переходит в режим «только чтение» или отказывает. Плановая замена выполняется без простоя."
			case crit:
				e.Urgency = "crit"
				e.Why = "Диск неисправен или сам предсказывает отказ (S.M.A.R.T.). Данные на нём под угрозой: нужно проверить резервные копии и заменить диск, пока он ещё читается."
			default:
				e.Urgency = "high"
				e.Why = "Растёт число ошибок диска (переназначенные или нечитаемые сектора, ошибки чтения и записи). Так диск деградирует до отказа; замена заранее избавляет от простоя и потери данных."
			}
			add(e)
		case strings.HasPrefix(kind, "ups:") && (strings.HasSuffix(kind, "replace") || strings.HasSuffix(kind, "selftest")):
			e.Item, e.Urgency = "Батарейный модуль ИБП", "high"
			var u *report.UPS
			if rec != nil && rec.Report != nil {
				// ups:<вид> — один ИБП, ups:<N>:<вид> — N-й из нескольких
				n := 1
				if p := strings.Split(kind, ":"); len(p) == 3 {
					fmt.Sscanf(p[1], "%d", &n)
				}
				if n >= 1 && n <= len(rec.Report.UPS) {
					u = &rec.Report.UPS[n-1]
				}
			} else if strings.HasPrefix(al.Key, "dev:") && al.HostID != "" {
				if st := a.status[al.HostID]; st != nil && st.Dev != nil {
					u = st.Dev.UPS
				}
			}
			if u != nil {
				e.Model = anJoin(strings.TrimSpace(u.Manufacturer+" "+u.Model), anIf(u.Serial != "", "S/N ИБП "+u.Serial))
			}
			if e.Server == "" {
				e.Server = "ИБП"
			}
			e.Why = "Батарея ИБП изношена (ИБП требует замену или не прошёл самотестирование). При отключении электричества ИБП не удержит нагрузку: серверы выключатся аварийно, возможна порча баз данных и файловых систем."
			add(e)
		case strings.HasPrefix(kind, "room:hot"):
			if roomDone[c.ID] {
				continue
			}
			roomDone[c.ID] = true
			e.Item, e.Urgency = "Обслуживание или дополнительный кондиционер серверной", "high"
			if kind == "room:hotx" {
				e.Urgency = "crit"
			}
			e.Server = "Серверное помещение"
			e.ServerModel = ""
			e.Model = "—"
			e.Detail = "письмо организации: «Отчёты» → «Температура в серверных»"
			e.Why = "Температура воздуха на входе серверов выше допустимой. При перегреве серверы снижают производительность и аварийно выключаются; диски, батареи кэша и блоки питания изнашиваются в разы быстрее. Нужен ремонт или обслуживание кондиционера, при недостаточной мощности — дополнительный (резервный) кондиционер."
			add(e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if anUrgencyRank[x.Urgency] != anUrgencyRank[y.Urgency] {
			return anUrgencyRank[x.Urgency] < anUrgencyRank[y.Urgency]
		}
		if x.Client != y.Client {
			return strings.ToLower(x.Client) < strings.ToLower(y.Client)
		}
		return x.Server < y.Server
	})
	return out
}

func anIf(ok bool, s string) string {
	if ok {
		return s
	}
	return ""
}

func (a *App) apiEquipment(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	a.mu.RLock()
	items := a.equipmentLocked(r.URL.Query().Get("client"), now)
	a.mu.RUnlock()
	if items == nil {
		items = []anEquip{}
	}
	writeJSON(w, map[string]interface{}{"items": items, "generated": now.Format("02.01.2006 15:04")})
}

// anTotal — строка «Итого к заказу»: одинаковые детали складываются.
type anTotal struct {
	Item, Model string
	Qty         int
	Urgency     string
}

func anTotals(items []anEquip) []anTotal {
	idx := map[string]int{}
	var out []anTotal
	for _, e := range items {
		k := e.Item + "|" + e.Model
		if i, ok := idx[k]; ok {
			out[i].Qty += e.Qty
			if anUrgencyRank[e.Urgency] < anUrgencyRank[out[i].Urgency] {
				out[i].Urgency = e.Urgency
			}
			continue
		}
		idx[k] = len(out)
		out = append(out, anTotal{Item: e.Item, Model: e.Model, Qty: e.Qty, Urgency: e.Urgency})
	}
	sort.SliceStable(out, func(i, j int) bool { return anUrgencyRank[out[i].Urgency] < anUrgencyRank[out[j].Urgency] })
	return out
}

// apiEquipmentReport — выписка для печати (format=csv — таблица для Excel).
func (a *App) apiEquipmentReport(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	cid := r.URL.Query().Get("client")
	a.mu.RLock()
	items := a.equipmentLocked(cid, now)
	c := a.findClient(cid)
	cname := ""
	if c != nil {
		cname = c.Name
	}
	parties := a.partiesLocked(c)
	a.mu.RUnlock()
	// номер и дата счёта (необязательно): пусто — поля «____» для заполнения от руки
	inv := strings.TrimSpace(r.URL.Query().Get("inv"))
	invDate := strings.TrimSpace(r.URL.Query().Get("invDate"))
	if t, err := time.Parse("2006-01-02", invDate); err == nil {
		invDate = t.Format("02.01.2006")
	}
	if len([]rune(inv)) > 40 {
		inv = string([]rune(inv)[:40])
	}
	if len([]rune(invDate)) > 40 {
		invDate = string([]rune(invDate)[:40])
	}
	if r.URL.Query().Get("format") == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="equipment-order-`+now.Format("20060102")+`.csv"`)
		w.Write([]byte("\xef\xbb\xbf")) // BOM: Excel открывает кириллицу
		cw := csv.NewWriter(w)
		cw.Comma = ';'
		cw.Write([]string{"Срочность", "Организация", "Сервер", "Модель сервера", "Что заказать", "Модель", "Характеристики", "Кол-во", "Причина", "Пояснение необходимости", "С какого времени", "Повторов за 90 дней"})
		for _, e := range items {
			cw.Write([]string{anUrgencyText[e.Urgency], csvSafe(e.Client), csvSafe(e.Server), csvSafe(e.ServerModel), e.Item, csvSafe(e.Model), csvSafe(e.Detail),
				fmt.Sprint(e.Qty), csvSafe(e.Reason), e.Why, e.Since.Local().Format("02.01.2006 15:04"), fmt.Sprint(e.Repeats)})
		}
		cw.Flush()
		return
	}
	type group struct {
		Client string
		Items  []anEquip
	}
	var groups []group
	for _, e := range items {
		if n := len(groups); n == 0 || groups[n-1].Client != e.Client {
			groups = append(groups, group{Client: e.Client})
		}
		groups[len(groups)-1].Items = append(groups[len(groups)-1].Items, e)
	}
	// внутри выписки — по организациям (порядок организаций — по самой срочной позиции)
	sort.SliceStable(groups, func(i, j int) bool {
		return anUrgencyRank[groups[i].Items[0].Urgency] < anUrgencyRank[groups[j].Items[0].Urgency]
	})
	nCrit := 0
	for _, e := range items {
		if e.Urgency == "crit" {
			nCrit++
		}
	}
	data := struct {
		Generated, Version, Client string
		Parties                    docParties
		Inv, InvDate               string
		Groups                     []group
		Totals                     []anTotal
		N, Crit, Orgs              int
		CSV                        string
	}{now.Format("02.01.2006 15:04"), version.Version, cname, parties, inv, invDate, groups, anTotals(items), len(items), nCrit, len(groups),
		"/api/analytics/equipment/report?format=csv&client=" + template.URLQueryEscaper(cid)}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := anEquipTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}

// csvSafe — защита от формул в Excel (имена приходят с устройств клиента).
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

var anEquipTmpl = template.Must(template.New("eq").Funcs(letterFuncs).Funcs(template.FuncMap{
	"urg":  func(u string) string { return anUrgencyText[u] },
	"date": func(t time.Time) string { return t.Local().Format("02.01.2006") },
}).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>Пояснительная записка к счёту{{if .Inv}} № {{.Inv}}{{end}}{{if .Client}} — {{.Client}}{{end}}</title>
<style>
*{box-sizing:border-box}body{font:13px/1.45 "Segoe UI",Arial,sans-serif;color:#1d2733;margin:0;background:#eef2f5}
.page{max-width:1180px;margin:20px auto;background:#fff;padding:32px 40px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{font-size:22px;margin:0 0 2px}h2{font-size:17px;margin:26px 0 8px;padding-bottom:6px;border-bottom:3px solid #1fbf86}.muted{color:#6b7a8c}
table{width:100%;border-collapse:collapse;margin:6px 0 10px}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e3e8ee;vertical-align:top}
th{background:#f4f7f9;font-weight:600;font-size:12px;color:#44546a}
.u{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap}
.u-crit{background:#fde2e1;color:#b3261e}.u-high{background:#fff1d6;color:#9a6200}.u-plan{background:#e3f1ff;color:#1d5fa8}
.why{color:#44546a;font-size:12px}.kpis{display:flex;gap:12px;margin:14px 0 4px;flex-wrap:wrap}
.kpi{flex:1;min-width:150px;border:1px solid #e3e8ee;border-radius:8px;padding:10px 14px}.kpi b{display:block;font-size:20px}.kpi span{color:#6b7a8c;font-size:12px}
.bar{position:sticky;top:0;background:#142a5c;color:#fff;padding:10px 20px;display:flex;gap:10px;align-items:center}
.bar button,.bar a{background:#2ee8a5;color:#0a224a;border:0;border-radius:6px;padding:7px 16px;font-weight:600;cursor:pointer;text-decoration:none;font-size:13px}
.head{display:flex;justify-content:space-between;align-items:flex-start}.logo{font-weight:700;color:#1fbf86}
.title{text-align:center;margin:18px 0 4px}.title h1{font-size:21px}.title .fill{display:inline-block;min-width:90px;border-bottom:1px solid #1d2733;padding:0 4px}
.title .fill:empty::before{content:"\00a0"}.title .muted{margin-top:4px}
@media print{.title .fill{border-bottom-color:#000}}
.sign{margin-top:34px;display:flex;justify-content:space-between;gap:30px}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0}.bar{display:none}tr{break-inside:avoid}}
</style></head><body>
<div class="bar"><button id="nm-print">Печать / сохранить в PDF</button><a href="{{.CSV}}">⬇ Таблица для Excel (CSV)</a><span>Номер и дату счёта можно вписать прямо на странице перед печатью</span></div>
<div class="page">
{{if .Parties.Client}}{{partiesBlock .Parties}}{{else}}<div class="nm-parties" style="font:12.5px/1.5 'Segoe UI',Arial,sans-serif;margin:0 0 6px"><div style="font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;color:#6b7a8c">Клиент</div><div style="font-weight:700;font-size:14px">Все организации (сводная записка)</div></div>{{partiesBlock .Parties}}{{end}}
<div class="title"><h1>Пояснительная записка к счёту № <span class="fill" contenteditable="true">{{.Inv}}</span> от <span class="fill" contenteditable="true">{{if .InvDate}}{{.InvDate}}{{else}}«___» ____________ 20___ г.{{end}}</span></h1>
<div class="muted">обоснование замены и покупки оборудования по уведомлениям системы мониторинга · сформирована {{.Generated}}</div></div>
{{if .N}}
<div class="kpis"><div class="kpi"><b>{{.N}}</b><span>позиций к заказу</span></div><div class="kpi"><b style="color:#b3261e">{{.Crit}}</b><span>нужны немедленно</span></div><div class="kpi"><b>{{.Orgs}}</b><span>организаций</span></div></div>
<h2>Итого к заказу</h2>
<table><tr><th>Что заказать</th><th>Модель</th><th>Кол-во</th><th>Срочность</th></tr>
{{range .Totals}}<tr><td><b>{{.Item}}</b></td><td>{{if .Model}}{{.Model}}{{else}}<span class="muted">уточнить по серверу</span>{{end}}</td><td>{{.Qty}}</td><td><span class="u u-{{.Urgency}}">{{urg .Urgency}}</span></td></tr>{{end}}
</table>
{{range .Groups}}<h2>{{.Client}}</h2>
<table><tr><th style="width:15%">Сервер</th><th style="width:22%">Что заказать · модель</th><th style="width:17%">Причина (уведомление)</th><th>Пояснение необходимости</th><th style="width:11%">Срочность</th></tr>
{{range .Items}}<tr><td><b>{{.Server}}</b>{{if .ServerModel}}<div class="muted">{{.ServerModel}}</div>{{end}}</td>
<td><b>{{.Item}}</b>{{if gt .Qty 1}} × {{.Qty}}{{end}}{{if .Model}}<div>{{.Model}}</div>{{end}}{{if .Detail}}<div class="muted">{{.Detail}}</div>{{end}}</td>
<td>{{.Reason}}<div class="muted">с {{date .Since}}{{if gt .Repeats 1}} · повторялась {{.Repeats}} раз за 90 дней{{end}}</div></td>
<td class="why">{{.Why}}</td><td><span class="u u-{{.Urgency}}">{{urg .Urgency}}</span></td></tr>{{end}}
</table>{{end}}
<div class="sign"><div>Исполнитель: <b>{{.Parties.Provider.Title}}</b><br><br>{{with .Parties.Provider.Signer}}{{.}} {{end}}____________________ / ____________ /<div class="muted" style="font-size:11px">подпись, Ф.И.О.</div></div><div>Дата: ____________</div></div>
{{else}}
<p style="margin-top:20px">Активных уведомлений, требующих замены или покупки оборудования, нет.</p>
{{end}}
{{reportFoot}}
</div>
<script src="/print.js"></script>
</body></html>`))
