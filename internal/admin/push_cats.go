package admin

// Группы событий для пушей на телефон (1.0.269, просьба владельца: «сюда
// необходимо присылать только ошибки серверов: проблемы с дисками — отказ,
// ошибки; перегрев CPU; ошибки RAM; недоступность ESXi и Hyper-V; ошибки
// бэкапа Vinchin»).
//
// По умолчанию включены только шесть групп «Ошибки серверов» — по ним
// приходят тревоги ЛЮБОЙ важности (датчики оборудования и часть отказов
// дисков поднимаются как «ВАЖНО»). Остальные группы (заявки, узлы, группы
// «Что мониторить», прочее) можно включить галочками; для них действует
// правило «КРИТИЧНО всегда, ВАЖНО — по галочке».
//
// Откуда берутся события (по коду панели, без догадок):
//   - диски: S.M.A.R.T. и Storage Spaces агента (smart:), перегрев диска
//     (temp:), RAID-контроллер, массив, диски, батарея кэша и хранилища
//     ESXi (raid:, hardware.go), события «ошибки диска или контроллера» из
//     журнала Windows (evt:disk:, services.go);
//   - процессор и память: датчики сервера из опроса оборудования — ESXi,
//     iDRAC/iLO (Redfish), SSH (hwsensor:, hardware.go): вид «cpu» и
//     «memory», температура с процессором в названии датчика; с 1.0.272 —
//     ошибки WHEA из журнала Windows (ecc:, hwhealth.go: ecc:cpu* —
//     процессор, остальные — память) и температура в серверной (room: —
//     в группу «Процессор: перегрев»). Температуру процессора агент Windows
//     не собирает;
//   - ESXi: узел вида «Хост VMware ESXi» или узел с опросом оборудования по
//     API ESXi не отвечает (host:), нет данных по API ESXi (offline
//     виртуального агента оборудования);
//   - Hyper-V: агент сервера, который присылает данные Hyper-V, не выходит
//     на связь (offline), нет данных о ВМ Hyper-V (hv), узел с адресом или
//     именем этого сервера не отвечает (host:);
//   - Vinchin: тревоги заданий Vinchin из правил «Резервные копии»
//     (backup:<задание> у записи вида vinchin).

import (
	"regexp"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/hw"
)

type pushCat struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Hint   string `json:"hint,omitempty"`
	Server bool   `json:"server,omitempty"` // «Ошибки серверов»: любая важность, включены по умолчанию
}

var pushServerCats = []pushCat{
	{"srvdisk", "Диски: отказ и ошибки", "S.M.A.R.T., RAID (деградация, отказ диска, батарея кэша), ошибки диска в журнале Windows, перегрев диска, недоступное хранилище ESXi", true},
	{"srvcpu", "Процессор: перегрев и ошибки", "датчики сервера (ESXi, iDRAC/iLO, SSH): температура и состояние процессора; жара и рост температуры в серверной; аппаратные ошибки процессора из журнала Windows (WHEA)", true},
	{"srvram", "Ошибки памяти (RAM)", "датчики памяти сервера (ESXi, iDRAC/iLO, SSH); исправленные и неисправимые ошибки памяти из журнала Windows (WHEA)", true},
	{"esxidown", "ESXi недоступен", "хост ESXi не отвечает или не отдаёт данные по API", true},
	{"hvdown", "Hyper-V недоступен", "сервер Hyper-V не отвечает, его агент не выходит на связь, нет данных о виртуальных машинах", true},
	{"vinchin", "Ошибки копий Vinchin", "задание завершилось с ошибкой, давно не было успешной копии, консоль Vinchin не отвечает", true},
}

func pushCats() []pushCat {
	out := append([]pushCat{}, pushServerCats...)
	out = append(out,
		pushCat{ID: "calls", Title: "Заявки пользователей", Hint: "кнопка «Позвать администратора» на компьютере пользователя"},
		pushCat{ID: "hosts", Title: "Прочие узлы недоступны", Hint: "сайты, роутеры, виртуальные машины и порты из карточек клиентов"})
	for _, c := range checkCats {
		out = append(out, pushCat{ID: c.ID, Title: c.Title, Hint: c.Hint})
	}
	return append(out, pushCat{ID: "other", Title: "Прочие тревоги", Hint: "всё, что не входит в группы выше"})
}

func pushServerCat(id string) bool {
	for _, c := range pushServerCats {
		if c.ID == id {
			return true
		}
	}
	return false
}

// pushCatsOn — включённые группы (по умолчанию — «Ошибки серверов»).
func pushCatsOn(p PushSettings) map[string]bool {
	on := map[string]bool{}
	if !p.CatsSet {
		for _, c := range pushServerCats {
			on[c.ID] = true
		}
		return on
	}
	for _, c := range p.Cats {
		on[c] = true
	}
	return on
}

// pushWanted — пройдёт ли тревога группы cat через галочки.
func pushWanted(p PushSettings, cat, sev string, recovered bool) bool {
	if !pushCatsOn(p)[cat] {
		return false
	}
	if recovered {
		return p.Recovered
	}
	return pushServerCat(cat) || cat == "calls" || sev == "critical" || p.Warning
}

var pushCPUSensorRe = regexp.MustCompile(`(?i)cpu|proc|socket|package|ЦП|процессор`)

// pushCatOfLocked — группа тревоги (a.mu).
func (a *App) pushCatOfLocked(al *Alert) string {
	key := al.Key
	switch {
	case strings.HasPrefix(key, "call:"):
		return "calls"
	case strings.HasPrefix(key, "host:"):
		if c, h := a.findHostLocked(strings.TrimPrefix(key, "host:")); h != nil {
			if pushIsESXi(h) {
				return "esxidown"
			}
			if a.pushHyperVHostLocked(c, h) {
				return "hvdown"
			}
		}
		return "hosts"
	case !strings.HasPrefix(key, "agent:"):
		return "other"
	}
	rest := key[len("agent:"):]
	i := strings.IndexByte(rest, ':')
	if i <= 0 {
		return "other"
	}
	id, kind := rest[:i], rest[i+1:]
	rec := a.agents[id]
	switch {
	case strings.HasPrefix(kind, "smart:"), strings.HasPrefix(kind, "raid:"), strings.HasPrefix(kind, "temp:"), strings.HasPrefix(kind, "evt:disk:"):
		return "srvdisk"
	case strings.HasPrefix(kind, "ecc:cpu"), strings.HasPrefix(kind, "room:"), strings.HasPrefix(kind, "sel:cpu"):
		return "srvcpu"
	case strings.HasPrefix(kind, "ecc:"), strings.HasPrefix(kind, "sel:mem"):
		return "srvram"
	case strings.HasPrefix(kind, "hwsensor:"):
		if c := pushSensorCat(rec, strings.TrimPrefix(kind, "hwsensor:"), al.Title); c != "" {
			return c
		}
	case kind == "hv":
		return "hvdown"
	case kind == "offline" && rec != nil:
		if rec.Source == "hardware" {
			if _, h := a.findHostLocked(rec.HostID); h != nil && pushIsESXi(h) {
				return "esxidown"
			}
		} else if rec.Source == "" && rec.Report != nil && rec.Report.HyperV != nil {
			return "hvdown"
		}
	case strings.HasPrefix(kind, "backup:") && rec != nil && rec.Report != nil:
		name := strings.TrimPrefix(kind, "backup:")
		for _, b := range rec.Report.Backups {
			if b.Name == name && strings.EqualFold(strings.TrimSpace(b.Kind), "vinchin") {
				return "vinchin"
			}
		}
	}
	if c := checkCatOf(key, id); c != "" {
		return c
	}
	return "other"
}

// pushSensorCat: процессор / память по датчику из отчёта оборудования; если
// отчёта уже нет — по заголовку тревоги (hardware.go: «оборудование
// сервера: <вид> — <датчик>»).
func pushSensorCat(rec *AgentRec, sensorID, title string) string {
	kind, name := "", ""
	if rec != nil && rec.Report != nil && rec.Report.Hardware != nil {
		for _, sn := range rec.Report.Hardware.Sensors {
			if sn.ID == sensorID {
				kind, name = sn.Kind, sn.Name
				break
			}
		}
	}
	if kind == "" {
		t := title
		if i := strings.Index(t, "оборудование сервера: "); i >= 0 {
			t = t[i+len("оборудование сервера: "):]
		}
		what := t
		if j := strings.Index(t, " — "); j >= 0 {
			what, name = t[:j], t[j+len(" — "):]
		}
		kind = map[string]string{"температура": "temperature", "память": "memory", "процессор": "cpu"}[what]
	}
	switch {
	case kind == "memory":
		return "srvram"
	case kind == "cpu", kind == "temperature" && pushCPUSensorRe.MatchString(name):
		return "srvcpu"
	}
	return ""
}

func pushIsESXi(h *Host) bool {
	return h.Kind == "esxi" || h.HW && hwKind(h) == hw.KindESXi
}

// pushHyperVHostLocked: узел — это сервер Hyper-V с агентом (адрес узла
// совпадает с IP агента или его именем).
func (a *App) pushHyperVHostLocked(c *Client, h *Host) bool {
	addr := strings.ToLower(hostOf(h.Address))
	if c == nil || addr == "" {
		return false
	}
	for _, rec := range a.agents {
		if rec.ClientID != c.ID || rec.Source != "" || rec.Report == nil || rec.Report.HyperV == nil {
			continue
		}
		r := rec.Report
		for _, n := range []string{rec.Hostname, r.Hostname} {
			if name := strings.ToLower(n); name != "" && (addr == name || strings.HasPrefix(addr, name+".")) {
				return true
			}
		}
		for _, ip := range r.IPs {
			if ip == addr {
				return true
			}
		}
	}
	return false
}
