package admin

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// ---------------------------------------------------------------- Анализ ESXi (ИИ)
//
// Кнопка «🧠 Анализ ESXi (ИИ)» на странице узла ESXi: панель сама строит
// текст полной картины хоста (процессоры: запас/потребление/переподписка,
// ВМ с их vCPU и потреблением, хранилища, снимки и «требуется
// консолидация», тревоги узла) и ставит его в канал расширения Chrome
// (aipanel.go) — так же, как «Разбор заражения» (aireport.go). Ответ
// сохраняется по ref «esxi:<agentId>». Наружу уходит только текст этого
// узла — без клиентов и контекста остальных.

// aiEsxiPrompt — текст запроса для Google. Уходит в адресной строке
// (как kind=report в aipanel.go), поэтому жёстко ограничен 4000 знаков.
// pairs — сверка «хост vs гость» (vmjournal.go): главный источник диагноза
// «Windows внутри тормозит, а ресурсы ВМ вроде в норме».
func aiEsxiPrompt(hw *report.Hardware, ver string, alerts []string, pairs []vmPair) string {
	var b strings.Builder
	b.WriteString("Ты — эксперт по виртуализации VMware vSphere. По данным мониторинга хоста ESXi оцени распределение вычислительных ресурсов и дай рекомендации по оптимальной настройке. Строго по плану, без вступления; каждую часть начинай с новой строки заглавными, ровно так:\n" +
		"СВОДКА\nОЦЕНКА\nСВЕРКА С ГОСТЯМИ\nУЗКИЕ МЕСТА\nРЕКОМЕНДАЦИИ\nПРОГНОЗ\n" +
		"В СВОДКЕ — 2–3 предложения о хосте, в ОЦЕНКЕ — запас, потребление и переподписку с числами, в СВЕРКЕ С ГОСТЯМИ — по каждой ВМ с расхождением: хост спокоен, а внутри тормозит (или balloon/swap/молчание агента), в УЗКИЕ МЕСТА — список проблем, в РЕКОМЕНДАЦИИ — нумерованный список (какую ВМ ужимать/расширять и на сколько), в ПРОГНОЗ — что будет при росте нагрузки. Пиши по-русски.\n\n")
	meta := "Хост: " + strings.TrimSpace(hw.Product)
	if hw.Host != "" {
		meta = "Хост: " + hw.Host + " (" + strings.TrimSpace(hw.Product) + ")"
	}
	if ver != "" {
		meta += ", агент " + ver
	}
	b.WriteString(meta + "\n")
	var on []report.HWVM
	vcpuAll, vcpuUp := 0, 0
	for _, v := range hw.VMs {
		vcpuAll += v.VCPU
		if v.Power == "poweredOn" {
			vcpuUp += v.VCPU
			on = append(on, v)
		}
	}
	if hw.CPUCores > 0 {
		line := fmt.Sprintf("Процессоры: %d ядер", hw.CPUCores)
		if hw.CPUThreads > hw.CPUCores {
			line += fmt.Sprintf("/%d потоков", hw.CPUThreads)
		}
		if hw.CPUMhz > 0 {
			line += fmt.Sprintf(" @ %.1f ГГц", float64(hw.CPUMhz)/1000)
		}
		if hw.CPUReserveMhz > 0 {
			line += fmt.Sprintf(", суммарный запас %.1f ГГц", float64(hw.CPUReserveMhz)/1000)
		}
		if hw.CPUModel != "" {
			line += " (" + hw.CPUModel + ")"
		}
		b.WriteString(line + "\n")
		if hw.CPUUsageMHz > 0 {
			pct := ""
			if hw.CPUReserveMhz > 0 {
				pct = fmt.Sprintf(" (%.0f%% запаса)", float64(hw.CPUUsageMHz)*100/float64(hw.CPUReserveMhz))
			}
			b.WriteString(fmt.Sprintf("Потребление хоста сейчас: %.1f ГГц%s\n", float64(hw.CPUUsageMHz)/1000, pct))
		}
		if len(hw.VMs) > 0 {
			line := fmt.Sprintf("Выдано: %d vCPU на %d ВМ (у работающих %d vCPU", vcpuAll, len(hw.VMs), vcpuUp)
			if hw.CPUThreads > 0 {
				line += fmt.Sprintf(", переподписка %.2f на поток", float64(vcpuAll)/float64(hw.CPUThreads))
			}
			b.WriteString(line + ")\n")
		}
	}
	sort.Slice(on, func(i, j int) bool { return on[i].CPUUsageMHz > on[j].CPUUsageMHz })
	if len(on) > 12 {
		on = on[:12]
	}
	if len(on) > 0 {
		b.WriteString("Работающие ВМ (vCPU · потребление МГц · ОЗУ МБ):\n")
		for _, v := range on {
			b.WriteString(fmt.Sprintf(" - %s: %d · %d · %d\n", v.Name, v.VCPU, v.CPUUsageMHz, v.MemMB))
		}
	}
	var cons []string
	for _, v := range hw.VMs {
		if v.Consolidate {
			cons = append(cons, v.Name)
		}
	}
	if len(cons) > 0 {
		b.WriteString("Требуется консолидация снимков (зависшие снимки): " + strings.Join(cons, ", ") + "\n")
	}
	for _, ds := range hw.Datastores {
		if ds.Capacity > 0 {
			free := int(ds.Free * 100 / ds.Capacity)
			if free < 25 {
				b.WriteString(fmt.Sprintf("Хранилище %s: свободно %d%%\n", ds.Name, free))
			}
		}
	}
	if len(alerts) > 0 {
		n := len(alerts)
		if n > 4 {
			n = 4
		}
		b.WriteString("Активные тревоги узла: ")
		for i, al := range alerts[:n] {
			if i > 0 {
				b.WriteString("; ")
			}
			b.WriteString(trimRunes(al, 120))
		}
		b.WriteString("\n")
	}
	aiGuestsSection(&b, pairs)
	return trimRunes(b.String(), 4000)
}

// aiGuestsSection — блок «Сверка с гостями» для промптов ESXi и Hyper-V:
// по каждой ВМ с расхождением — показания хоста и гостя, среднее/пик за
// 3 дня, вердикты (переподписка, balloon/swap, молчание агента).
func aiGuestsSection(b *strings.Builder, pairs []vmPair) {
	var rows []string
	for _, p := range pairs {
		v := guestVerdicts(p)
		if len(v) == 0 && p.GuestCPU == 0 {
			continue // нет расхождений и нет данных гостя — строка не нужна
		}
		line := fmt.Sprintf(" - %s: хост ЦП %.0f%% (ср. 3 дн %.0f%%, пик %.0f%%)", p.Name, p.HostCPU, p.AvgCPU, p.MaxCPU)
		if p.GuestCPU > 0 {
			line += fmt.Sprintf(", гость: ЦП %.0f%%, ОЗУ %.0f%%", p.GuestCPU, p.GuestMem)
		}
		if p.GuestDisk > 0 {
			line += fmt.Sprintf(", свободно %.0f%%", p.GuestDisk)
		}
		if len(v) > 0 {
			line += " — " + strings.Join(v, "; ")
		}
		rows = append(rows, line)
	}
	if len(rows) == 0 {
		return
	}
	b.WriteString("Сверка с гостями (хост vs Windows внутри ВМ; расхождения — главный признак «ресурсы вроде в норме, а тормозит»):\n")
	for _, r := range rows {
		b.WriteString(trimRunes(r, 240) + "\n")
	}
}

// apiAgentAIEsxi: POST agents/{id}/ai-esxi — постановка полной картины узла
// ESXi в очередь Google ИИ (канал aipanel.go). Ответ панели: {ok, id, ref};
// готовый отчёт приходит в state.ai.answers по ref «esxi:<agentId>».
func (a *App) apiAgentAIEsxi(w http.ResponseWriter, r *http.Request, agentID string) {
	if r.Method != http.MethodPost {
		writeErr(w, 405, "нужен POST")
		return
	}
	// тело опционально: обычная кнопка шлёт {}, «Пересобрать» — {force:true}
	var in struct {
		Force bool `json:"force"`
	}
	_ = readJSON(r, &in)
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.agents[agentID]
	if rec == nil {
		writeErr(w, 404, "агент не найден")
		return
	}
	var hw *report.Hardware
	if rec.Report != nil {
		hw = rec.Report.Hardware
	}
	if hw == nil || (hw.CPUCores == 0 && len(hw.VMs) == 0) {
		writeErr(w, 400, "данных ESXi пока нет — опрос оборудования не выполнялся")
		return
	}
	var alerts []string
	for _, al := range a.alerts {
		if al.Active && al.AgentID == rec.ID && !al.Approved && !strings.HasPrefix(al.Key, "call:") {
			alerts = append(alerts, al.Title)
		}
	}
	ver := ""
	if rec.Report != nil {
		ver = rec.Report.AgentVersion
	}
	prompt := aiEsxiPrompt(hw, ver, alerts, a.vmGuestPairs(rec, time.Now()))
	// одна живая задача на ref: повторная кнопка заменяет старую (в любом
	// состоянии — done/failed в очереди больше не нужны)
	a.queueAI(w, "esxi:"+rec.ID, prompt, in.Force)
}

// aiHVPrompt — текст запроса для Hyper-V хоста: назначение vCPU/памяти,
// давление динамической памяти, сверка с гостями, тревоги. Ref = «hv:<id>».
func aiHVPrompt(host, ver string, hv *report.HyperV, alerts []string, pairs []vmPair) string {
	var b strings.Builder
	b.WriteString("Ты — эксперт по виртуализации Microsoft Hyper-V. По данным мониторинга хоста оцени распределение вычислительных ресурсов и дай рекомендации по оптимальной настройке. Строго по плану, без вступления; каждую часть начинай с новой строки заглавными, ровно так:\n" +
		"СВОДКА\nОЦЕНКА\nСВЕРКА С ГОСТЯМИ\nУЗКИЕ МЕСТА\nРЕКОМЕНДАЦИИ\nПРОГНОЗ\n" +
		"В СВОДКЕ — 2–3 предложения о хосте, в ОЦЕНКЕ — переподписку и память с числами, в СВЕРКЕ С ГОСТЯМИ — по каждой ВМ с расхождением, в УЗКИЕ МЕСТА — список проблем, в РЕКОМЕНДАЦИИ — нумерованный список (какую ВМ ужимать/расширять и на сколько), в ПРОГНОЗ — что будет при росте нагрузки. Пиши по-русски.\n\n")
	meta := "Хост: " + host
	if ver != "" {
		meta += ", агент " + ver
	}
	b.WriteString(meta + "\n")
	if hv.LogicalCPUs > 0 {
		vcpu := 0
		for _, vm := range hv.VMs {
			if vm.State == "Running" {
				vcpu += vm.VCPU
			}
		}
		line := fmt.Sprintf("Процессоры: %d логических, работающим ВМ назначено %d vCPU", hv.LogicalCPUs, vcpu)
		if vcpu > hv.LogicalCPUs*2 {
			line += " (переподписка выше ×2)"
		}
		b.WriteString(line + "\n")
	}
	if hv.MemTotal > 0 {
		assign, demand := uint64(0), uint64(0)
		for _, vm := range hv.VMs {
			if vm.State == "Running" {
				assign += vm.MemAssign
				demand += vm.MemDemand
			}
		}
		b.WriteString(fmt.Sprintf("Память: назначено %.0f ГБ, требуется (demand) %.0f ГБ из %.0f ГБ хоста\n",
			float64(assign)/(1<<30), float64(demand)/(1<<30), float64(hv.MemTotal)/(1<<30)))
	}
	n := len(hv.VMs)
	if n > 12 {
		n = 12
	}
	if n > 0 {
		b.WriteString("Виртуальные машины (состояние · ЦП % · vCPU · память ГБ):\n")
		for _, vm := range hv.VMs[:n] {
			line := fmt.Sprintf(" - %s: %s · %.0f%% · %d · %.0f", vm.Name, vm.State, vm.CPU, vm.VCPU, float64(vm.MemAssign)/(1<<30))
			if vm.MemStatus != "" && vm.MemStatus != "OK" {
				line += " (память: " + vm.MemStatus + ")"
			}
			b.WriteString(trimRunes(line, 160) + "\n")
		}
	}
	if len(alerts) > 0 {
		m := len(alerts)
		if m > 4 {
			m = 4
		}
		b.WriteString("Активные тревоги узла: ")
		for i, al := range alerts[:m] {
			if i > 0 {
				b.WriteString("; ")
			}
			b.WriteString(trimRunes(al, 120))
		}
		b.WriteString("\n")
	}
	aiGuestsSection(&b, pairs)
	return trimRunes(b.String(), 4000)
}

// apiAgentAIHV: POST agents/{id}/ai-hv — полная картина Hyper-V в Google ИИ.
func (a *App) apiAgentAIHV(w http.ResponseWriter, r *http.Request, agentID string) {
	if r.Method != http.MethodPost {
		writeErr(w, 405, "нужен POST")
		return
	}
	var in struct {
		Force bool `json:"force"`
	}
	_ = readJSON(r, &in)
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.agents[agentID]
	if rec == nil {
		writeErr(w, 404, "агент не найден")
		return
	}
	var hv *report.HyperV
	ver := ""
	if rec.Report != nil {
		hv, ver = rec.Report.HyperV, rec.Report.AgentVersion
	}
	if hv == nil || len(hv.VMs) == 0 {
		writeErr(w, 400, "данных Hyper-V пока нет — агент ещё не прислал список ВМ")
		return
	}
	var alerts []string
	for _, al := range a.alerts {
		if al.Active && al.AgentID == rec.ID && !al.Approved && !strings.HasPrefix(al.Key, "call:") {
			alerts = append(alerts, al.Title)
		}
	}
	prompt := aiHVPrompt(rec.Hostname, ver, hv, alerts, a.vmGuestPairs(rec, time.Now()))
	a.queueAI(w, "hv:"+rec.ID, prompt, in.Force)
}

// queueAI — общая постановка отчёта в канал (замена живой задачи на ref,
// «Пересобрать» стирает прошлый ответ).
func (a *App) queueAI(w http.ResponseWriter, ref, prompt string, force bool) {
	for i, q := range a.ai {
		if q.Ref == ref {
			a.ai = append(a.ai[:i], a.ai[i+1:]...)
			break
		}
	}
	if force && a.data.AIMap != nil {
		delete(a.data.AIMap, ref)
		a.requestSave()
	}
	q := &AIReq{ID: newID(), Kind: "report", Ref: ref, Text: prompt, State: "ready", Created: time.Now()}
	a.ai = append(a.ai, q)
	if len(a.ai) > aiQueueMax {
		a.ai = a.ai[len(a.ai)-aiQueueMax:]
	}
	writeJSON(w, map[string]interface{}{"ok": true, "id": q.ID, "ref": ref})
}
