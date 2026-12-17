package admin

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- Журнал нагрузки ВМ (1.0.183)
//
// Серии истории по каждой ВМ хоста (History, history.go): потребление ЦП
// (% запаса хоста для ESXi, % назначенных vCPU для Hyper-V), давление
// памяти ESXi (balloon/swap, МБ) и назначенное ОЗУ Hyper-V (ГБ). Ключи:
//   hw:<agentId>:vm:<имя ВМ>:cpu | :balloon | :swap
//   hv:<agentId>:vm:<имя ВМ>:cpu | :mem
// Графики рисует страница хоста из /api/history?prefix=… (данные уже есть).
//
// Сверка с гостями (особое требование): бывает, что процессор, память и
// диски ВМ на хосте «в норме», а Windows внутри тормозит. vmGuestPairs
// сопоставляет каждую ВМ с агентом NetMonitor внутри неё (ESXi — по BIOS
// UUID, Hyper-V — по совпадению имени) и сравнивает показания хоста с
// показаниями гостя: ЦП, ОЗУ, диск, давление balloon/swap, молчание агента
// включённой ВМ (гость завис). Эти же пары уходят в Google ИИ (aiesxi.go).

// vmPair — «хост vs гость» для одной ВМ.
type vmPair struct {
	Name      string  `json:"name"`
	Power     string  `json:"power,omitempty"`
	HostCPU   float64 `json:"hostCpu,omitempty"`  // % (запаса хоста / назначенных vCPU)
	GuestCPU  float64 `json:"guestCpu,omitempty"` // % всех ядер ВМ (агент внутри)
	GuestMem  float64 `json:"guestMem,omitempty"` // % ОЗУ (агент внутри)
	GuestDisk float64 `json:"guestDisk,omitempty"`
	SilentSec int64   `json:"silentSec,omitempty"` // агент молчит при включённой ВМ
	SilentMin int64   `json:"silentMin,omitempty"` // как давно (минут)
	BalloonMB int     `json:"balloonMB,omitempty"`
	SwapMB    int     `json:"swapMB,omitempty"`
	MemStatus string  `json:"memStatus,omitempty"` // давление динамической памяти Hyper-V
	AvgCPU    float64 `json:"avgCpu,omitempty"`    // среднее за 3 дня (серия хоста)
	MaxCPU    float64 `json:"maxCpu,omitempty"`
	AgentID   string  `json:"agentId,omitempty"`
}

// recordVMHistoryLocked — серии ВМ текущего отчёта (под a.mu).
func (a *App) recordVMHistoryLocked(rec *AgentRec, now time.Time) {
	r := rec.Report
	if r == nil {
		return
	}
	if rec.isHW() && r.Hardware != nil {
		reserve := r.Hardware.CPUReserveMhz
		for _, vm := range r.Hardware.VMs {
			if vm.Name == "" {
				continue
			}
			k := "hw:" + rec.ID + ":vm:" + vm.Name
			if vm.CPUUsageMHz > 0 && reserve > 0 {
				a.history.Add(k+":cpu", now, float64(vm.CPUUsageMHz)*100/float64(reserve))
			}
			if vm.BalloonMB > 0 {
				a.history.Add(k+":balloon", now, float64(vm.BalloonMB))
			}
			if vm.SwapMB > 0 {
				a.history.Add(k+":swap", now, float64(vm.SwapMB))
			}
		}
	}
	if r.HyperV != nil {
		for _, vm := range r.HyperV.VMs {
			if vm.Name == "" {
				continue
			}
			k := "hv:" + rec.ID + ":vm:" + vm.Name
			a.history.Add(k+":cpu", now, vm.CPU) // % назначенных vCPU
			if vm.MemAssign > 0 {
				a.history.Add(k+":mem", now, float64(vm.MemAssign)/(1<<30))
			}
		}
	}
}

// vmStats — среднее и максимум серии за последние дни (для ИИ и бейджей).
func (a *App) vmStats(key string, now time.Time, days int) (avg, max float64) {
	pts := a.history.QueryRes(key, now.AddDate(0, 0, -days), now.Add(time.Hour), 0)
	n := int32(0)
	for _, p := range pts {
		if p.N <= 0 {
			continue
		}
		avg += p.Avg * float64(p.N)
		max = fmax(max, p.Max)
		n += p.N
	}
	if n > 0 {
		avg /= float64(n)
	}
	return avg, max
}

func fmax(a, b float64) float64 {
	if b > a {
		return b
	}
	return a
}

// vmGuestPairs — «хост vs гость» по всем ВМ (под a.mu; нужен vmAgentsLocked).
func (a *App) vmGuestPairs(rec *AgentRec, now time.Time) []vmPair {
	r := rec.Report
	if r == nil {
		return nil
	}
	agents := a.vmAgentsLocked(rec)
	pre := "hw:" + rec.ID + ":vm:" // ключ серии ЦП для vmStats
	if !rec.isHW() {
		pre = "hv:" + rec.ID + ":vm:"
	}
	names := map[string]string{} // lower(name) -> agent id (Hyper-V: по имени)
	for _, o := range a.agents {
		if o.Source != "" || o.Report == nil || rec.ClientID != "" && o.ClientID != rec.ClientID {
			continue
		}
		names[stringsLower(o.Hostname)] = o.ID
	}
	var out []vmPair
	pair := func(name, power string, hostCPU float64, balloon, swap int, memStatus string) *vmPair {
		p := &vmPair{Name: name, Power: power, HostCPU: hostCPU, BalloonMB: balloon, SwapMB: swap, MemStatus: memStatus}
		p.AvgCPU, p.MaxCPU = a.vmStats(pre+name+":cpu", now, 3)
		out = append(out, *p)
		return &out[len(out)-1]
	}
	guest := func(p *vmPair, name, power string) {
		aid := agents[name]
		if aid == "" {
			aid = names[stringsLower(name)]
		}
		if aid == "" {
			return
		}
		o := a.agents[aid]
		if o == nil || o.Report == nil {
			return
		}
		p.AgentID = aid
		p.GuestCPU, p.GuestMem = o.Report.CPU, o.Report.MemPct
		for _, d := range o.Report.Disks {
			if d.Total > 0 {
				pct := float64(d.Free) * 100 / float64(d.Total)
				if p.GuestDisk == 0 || pct < p.GuestDisk {
					p.GuestDisk = pct
				}
			}
		}
		if o.isVirtual() {
			return // Zabbix-запись без связи
		}
		// включённая ВМ: ESXi poweredOn, Hyper-V Running (+суффикс Critical, как в hyperv.go)
		if power == "poweredOn" || strings.TrimSuffix(power, "Critical") == "Running" {
			if dt := now.Sub(o.LastSeen); dt > 15*time.Minute {
				p.SilentSec = int64(dt.Seconds())
				p.SilentMin = int64(dt.Minutes())
			}
		}
	}
	if rec.isHW() && r.Hardware != nil {
		reserve := r.Hardware.CPUReserveMhz
		for _, vm := range r.Hardware.VMs {
			if vm.Name == "" || vm.Power == "poweredOff" || vm.Power == "suspended" {
				continue
			}
			host := 0.0
			if reserve > 0 && vm.CPUUsageMHz > 0 {
				host = float64(vm.CPUUsageMHz) * 100 / float64(reserve)
			}
			p := pair(vm.Name, vm.Power, host, vm.BalloonMB, vm.SwapMB, "")
			guest(p, vm.Name, vm.Power)
		}
	}
	if r.HyperV != nil {
		for _, vm := range r.HyperV.VMs {
			if base := strings.TrimSuffix(vm.State, "Critical"); vm.Name == "" || base == "Off" || base == "Saved" || base == "Paused" {
				continue
			}
			p := pair(vm.Name, vm.State, vm.CPU, 0, 0, vm.MemStatus)
			guest(p, vm.Name, vm.State)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func stringsLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 32
		}
	}
	return string(b)
}

// apiVMJournal: GET agents/{id}/vm-journal — пары «хост vs гость» и список
// серий журнала (графики UI берёт из /api/history?prefix=…).
func (a *App) apiVMJournal(w http.ResponseWriter, r *http.Request, agentID string) {
	if r.Method != http.MethodGet {
		writeErr(w, 405, "нужен GET")
		return
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	rec := a.agents[agentID]
	if rec == nil {
		writeErr(w, 404, "агент не найден")
		return
	}
	now := time.Now()
	pairs := a.vmGuestPairs(rec, now)
	prefix := ""
	if rec.isHW() {
		prefix = "hw:" + rec.ID + ":vm:"
	} else if rec.Report != nil && rec.Report.HyperV != nil {
		prefix = "hv:" + rec.ID + ":vm:"
	}
	writeJSON(w, map[string]interface{}{"prefix": prefix, "pairs": pairs})
}

// guestVerdicts — бейджи расхождений для строки ВМ (UI и ИИ одинаково).
// Хост спокоен, а внутри ВМ ЦП на пределе — переподписка/мало vCPU;
// balloon/swap > 0 — хост уже душит ВМ по памяти; агент включённой ВМ
// молчит — гостевая Windows зависла.
func guestVerdicts(p vmPair) []string {
	var out []string
	if p.SilentMin > 0 {
		out = append(out, "агент молчит "+strconv.Itoa(int(p.SilentMin))+" мин — Windows внутри могла зависнуть")
	}
	if p.BalloonMB > 0 {
		out = append(out, "balloon "+strconv.Itoa(p.BalloonMB)+" МБ — хост отбирает память ВМ")
	}
	if p.SwapMB > 0 {
		out = append(out, "swap "+strconv.Itoa(p.SwapMB)+" МБ — выгрузка в файл хоста")
	}
	if p.HostCPU > 0 && p.HostCPU < 50 && p.GuestCPU > 80 {
		out = append(out, "хост спокоен ("+strconv.Itoa(int(p.HostCPU))+"%), а внутри ВМ ЦП "+strconv.Itoa(int(p.GuestCPU))+"% — мало vCPU или переподписка")
	}
	if p.MemStatus != "" && p.MemStatus != "OK" {
		out = append(out, "давление динамической памяти: "+p.MemStatus)
	}
	if p.GuestDisk > 0 && p.GuestDisk < 10 {
		out = append(out, "внутри ВМ свободно "+strconv.Itoa(int(p.GuestDisk))+"% диска")
	}
	return out
}
