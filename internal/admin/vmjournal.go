package admin

import (
	"fmt"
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
// памяти ESXi (balloon/swap, МБ), память ВМ на хосте ESXi (занято, ГБ,
// 1.0.299) и назначенное ОЗУ Hyper-V (ГБ). Ключи:
//   hw:<agentId>:vm:<имя ВМ>:cpu | :mem | :balloon | :swap
//   hv:<agentId>:vm:<имя ВМ>:cpu | :mem
// Графики рисует страница хоста из /api/history?prefix=… (данные уже есть).
//
// Сверка с гостями (особое требование): бывает, что процессор, память и
// диски ВМ на хосте «в норме», а Windows внутри тормозит. vmGuestPairs
// сопоставляет каждую ВМ с агентом Zentrix CSL внутри неё (ESXi — по BIOS
// UUID, Hyper-V — по совпадению имени) и сравнивает показания хоста с
// показаниями гостя: ЦП, ОЗУ, диск, давление balloon/swap, молчание агента
// включённой ВМ (гость завис). Эти же пары уходят в Google ИИ (aiesxi.go).

// vmPair — «хост vs гость» для одной ВМ.
type vmPair struct {
	Name      string  `json:"name"`
	Power     string  `json:"power,omitempty"`
	HostCPU   float64 `json:"hostCpu,omitempty"` // % (запаса хоста / назначенных vCPU)
	HostMem   float64 `json:"hostMem,omitempty"` // % ОЗУ хоста: ESXi — занято ВМ на хосте, Hyper-V — выделено ВМ (1.0.299)
	HostMemMB int     `json:"hostMemMB,omitempty"`
	MemMB     int     `json:"memMB,omitempty"`    // назначено ВМ, МБ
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
			if vm.HostMemMB > 0 {
				a.history.Add(k+":mem", now, float64(vm.HostMemMB)/1024) // ГБ на хосте (1.0.299)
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
			p.HostMemMB, p.MemMB = vm.HostMemMB, vm.MemMB
			ram := vm.HostRAMMB
			if ram == 0 {
				ram = r.Hardware.MemoryMB
			}
			if vm.HostMemMB > 0 && ram > 0 {
				p.HostMem = float64(vm.HostMemMB) * 100 / float64(ram)
			}
			guest(p, vm.Name, vm.Power)
		}
	}
	if r.HyperV != nil {
		for _, vm := range r.HyperV.VMs {
			if base := strings.TrimSuffix(vm.State, "Critical"); vm.Name == "" || base == "Off" || base == "Saved" || base == "Paused" {
				continue
			}
			p := pair(vm.Name, vm.State, vm.CPU, 0, 0, vm.MemStatus)
			p.MemMB = int(vm.MemAssign >> 20)
			p.HostMemMB = p.MemMB
			if vm.MemAssign > 0 && r.HyperV.MemTotal > 0 {
				p.HostMem = float64(vm.MemAssign) * 100 / float64(r.HyperV.MemTotal)
			}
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

// aiJournalPrompt — текст запроса «Анализ журнала (ИИ)»: статистика серий
// журнала за выбранный период (среднее/пик ЦП каждой ВМ, balloon/swap ESXi,
// ОЗУ Hyper-V) + текущая сверка с гостями. Ref «vmj:<agentId>». Наружу
// уходят только обезличенные обозначения («ВМ 1», «Хост» — ainames.go,
// запрос владельца 1.0.251); легенда с расшифровкой номеров остаётся
// в панели. Пустая строка — журнал за период пуст (ошибка, а не запрос).
func (a *App) aiJournalPrompt(rec *AgentRec, days int, vm string, now time.Time) (string, string) {
	r := rec.Report
	hw := rec.isHW() && r != nil && r.Hardware != nil
	kind := "Microsoft Hyper-V"
	if hw {
		kind = "VMware ESXi"
	}
	period := "сутки (24 ч)"
	if days > 1 {
		period = fmt.Sprintf("%d дн.", days)
	}
	var b strings.Builder
	b.WriteString("Проанализируйте журнал нагрузки виртуальных машин хоста " + kind + " за " + period + ": найдите узкие места и подскажите оптимальную настройку. Ответьте по-русски, разделами: СВОДКА (2–3 предложения о нагрузке за период), ОЦЕНКА (по каждой заметной ВМ средние и пики с числами), СВЕРКА С ГОСТЯМИ (где хост спокоен, а внутри тормозит), УЗКИЕ МЕСТА (хронические пики, давление памяти, переподписка), РЕКОМЕНДАЦИИ (нумерованный список: какую ВМ ужимать или расширять и на сколько), ПРОГНОЗ (что будет при росте нагрузки). Журнал:\n\n")
	meta := "Хост: " + kind + ", журнал за " + period
	if r != nil && r.AgentVersion != "" {
		meta += ", агент " + r.AgentVersion
	}
	b.WriteString(meta + "\n")
	an := newAINames()
	an.setHost(rec.Hostname)
	pre := "hw:" + rec.ID + ":vm:"
	if !hw {
		pre = "hv:" + rec.ID + ":vm:"
	}
	names := map[string]bool{}
	if hw {
		for _, v := range r.Hardware.VMs {
			if v.Name != "" {
				names[v.Name] = true
			}
		}
	} else if r != nil && r.HyperV != nil {
		for _, v := range r.HyperV.VMs {
			if v.Name != "" {
				names[v.Name] = true
			}
		}
	}
	type jr struct {
		name             string
		cpuAvg, cpuMax   float64
		balAvg, balMax   float64
		swapMax          float64
		memAvg           float64
	}
	var rows []jr
	for name := range names {
		if vm != "" && name != vm {
			continue
		}
		x := jr{name: name}
		x.cpuAvg, x.cpuMax = a.vmStats(pre+name+":cpu", now, days)
		if hw {
			x.balAvg, x.balMax = a.vmStats(pre+name+":balloon", now, days)
			_, x.swapMax = a.vmStats(pre+name+":swap", now, days)
			x.memAvg, _ = a.vmStats(pre+name+":mem", now, days) // ГБ на хосте (1.0.299)
		} else {
			x.memAvg, _ = a.vmStats(pre+name+":mem", now, days)
		}
		if x.cpuAvg == 0 && x.cpuMax == 0 && x.balAvg == 0 && x.balMax == 0 && x.memAvg == 0 {
			continue // по этой ВМ за период ничего не писалось
		}
		rows = append(rows, x)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].cpuAvg > rows[j].cpuAvg })
	if len(rows) > 15 {
		rows = rows[:15]
	}
	if len(rows) == 0 {
		return "", ""
	}
	b.WriteString("Журнал за период (среднее и пик):\n")
	for _, x := range rows {
		line := fmt.Sprintf(" - %s: ЦП ср %.0f%% (пик %.0f%%)", an.vm(x.name), x.cpuAvg, x.cpuMax)
		if hw {
			if x.balMax > 0 {
				line += fmt.Sprintf(", balloon ср %.0f МБ (пик %.0f)", x.balAvg, x.balMax)
			}
			if x.swapMax > 0 {
				line += fmt.Sprintf(", swap пик %.0f МБ", x.swapMax)
			}
			if x.memAvg > 0 {
				line += fmt.Sprintf(", ОЗУ на хосте ср %.1f ГБ", x.memAvg)
			}
		} else if x.memAvg > 0 {
			line += fmt.Sprintf(", ОЗУ назначено ср %.0f ГБ", x.memAvg)
		}
		b.WriteString(line + "\n")
	}
	pairs := a.vmGuestPairs(rec, now)
	if vm != "" {
		var f []vmPair
		for _, p := range pairs {
			if p.Name == vm {
				f = append(f, p)
			}
		}
		pairs = f
	}
	aiGuestsSection(&b, pairs, an)
	return trimRunes(b.String(), 4000), an.legend()
}

// apiAgentAIJournal: POST agents/{id}/ai-journal — журнал нагрузки ВМ за
// выбранный период (тело {days, vm, force}) в Google ИИ (канал aipanel.go).
// Ответ панели: {ok, id, ref}; готовый отчёт приходит в state.ai.answers
// по ref «vmj:<agentId>».
func (a *App) apiAgentAIJournal(w http.ResponseWriter, r *http.Request, agentID string) {
	if r.Method != http.MethodPost {
		writeErr(w, 405, "нужен POST")
		return
	}
	var in struct {
		Days  int    `json:"days"`
		VM    string `json:"vm"`
		Force bool   `json:"force"`
	}
	_ = readJSON(r, &in)
	if in.Days <= 0 {
		in.Days = 7
	}
	if in.Days > 365 {
		in.Days = 365
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.agents[agentID]
	if rec == nil {
		writeErr(w, 404, "агент не найден")
		return
	}
	if rec.Report == nil || (rec.Report.Hardware == nil && rec.Report.HyperV == nil) {
		writeErr(w, 400, "данных гипервизора пока нет — опрос не выполнялся")
		return
	}
	prompt, legend := a.aiJournalPrompt(rec, in.Days, in.VM, time.Now())
	if prompt == "" {
		writeErr(w, 400, vmJournalEmptyReason(rec, in.Days))
		return
	}
	a.queueAI(w, "vmj:"+rec.ID, prompt, legend, in.Force)
}

// vmJournalEmptyReason — почему журнал нагрузки ВМ пуст (1.0.190): раньше
// кнопка «🧠 Анализ журнала» отвечала просто «за период ничего не записано»,
// и причину приходилось искать вручную. Самые частые: опрос гипервизора не
// проходит (сменился сертификат/пароль, сеть — PollErr), агент-опылитель
// старше 1.0.183 (потребление ВМ ещё не собирается), в отчёте нет ВМ.
func vmJournalEmptyReason(rec *AgentRec, days int) string {
	r := rec.Report
	var parts []string
	if rec.PollErr != "" {
		parts = append(parts, "опрос гипервизора не проходит: "+rec.PollErr)
	}
	if r != nil && versionLess(r.AgentVersion, "1.0.183") {
		parts = append(parts, "агент-опылитель "+r.AgentVersion+" старее 1.0.183 — обновите его, потребление ВМ ещё не собирается")
	}
	n := 0
	if r != nil && r.Hardware != nil {
		n = len(r.Hardware.VMs)
	} else if r != nil && r.HyperV != nil {
		n = len(r.HyperV.VMs)
	}
	if n == 0 {
		parts = append(parts, "в последнем отчёте нет виртуальных машин")
	} else {
		parts = append(parts, fmt.Sprintf("ВМ есть (%d), но за %s потребление не записано — всё это время не было успешных опросов", n, pluralDays(days)))
	}
	return "журнал пуст: " + strings.Join(parts, "; ")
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
	// память — как ЦП (1.0.299): хост ВМ не душит (нет balloon/swap и
	// давления динамической памяти), а внутри Windows память на пределе —
	// ВМ назначено мало ОЗУ
	if p.GuestMem > 90 && p.BalloonMB == 0 && p.SwapMB == 0 && (p.MemStatus == "" || p.MemStatus == "OK") && p.MemMB > 0 {
		out = append(out, "хост память не отбирает, а внутри ВМ занято "+strconv.Itoa(int(p.GuestMem))+"% ОЗУ — ВМ назначено мало памяти ("+strconv.FormatFloat(float64(p.MemMB)/1024, 'f', 1, 64)+" ГБ)")
	}
	if p.GuestDisk > 0 && p.GuestDisk < 10 {
		out = append(out, "внутри ВМ свободно "+strconv.Itoa(int(p.GuestDisk))+"% диска")
	}
	return out
}
