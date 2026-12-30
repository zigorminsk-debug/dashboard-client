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
// Наружу уходят только обезличенные обозначения («ВМ 1», «Хранилище 2»,
// «Хост» — ainames.go, запрос владельца 1.0.251); соответствие номеров
// реальным именам возвращается легендой для панели, в Google она не идёт.
// pairs — сверка «хост vs гость» (vmjournal.go): главный источник диагноза
// «Windows внутри тормозит, а ресурсы ВМ вроде в норме».
func aiEsxiPrompt(hw *report.Hardware, ver string, alerts []string, pairs []vmPair) (string, string) {
	an := newAINames()
	an.setHost(hw.Host)
	var b strings.Builder
	// 1.0.191: Google ИИ-режим отклонял запросы в стиле «инструкции боту»
	// («Ты — эксперт…», «Строго по плану… ровно так») — «Не удается дать
	// ответ на этот поисковый запрос». Естественная формулировка-вопрос с
	// теми же разделами проходит; автоповтор расширения остаётся на случай
	// спорадических отказов.
	b.WriteString("По данным мониторинга хоста ESXi проанализируйте распределение вычислительных ресурсов между виртуальными машинами и подскажите оптимальную настройку. Ответьте по-русски, разделами: СВОДКА (2–3 предложения о хосте), ОЦЕНКА (запас, потребление и переподписка с числами), СВЕРКА С ГОСТЯМИ (где хост спокоен, а внутри ВМ тормозит — balloon/swap/молчание агента), УЗКИЕ МЕСТА (список проблем), РЕКОМЕНДАЦИИ (нумерованный список: какую ВМ ужимать или расширять и на сколько), ПРОГНОЗ (что будет при росте нагрузки). Данные мониторинга:\n\n")
	// 1.0.251: имя хоста наружу не уходит — только продукт и версия агента.
	meta := "Хост: " + strings.TrimSpace(hw.Product)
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
			b.WriteString(fmt.Sprintf(" - %s: %d · %d · %d\n", an.vm(v.Name), v.VCPU, v.CPUUsageMHz, v.MemMB))
		}
	}
	var cons []string
	for _, v := range hw.VMs {
		if v.Consolidate {
			cons = append(cons, an.vm(v.Name))
		}
	}
	if len(cons) > 0 {
		b.WriteString("Требуется консолидация снимков (зависшие снимки): " + strings.Join(cons, ", ") + "\n")
	}
	for _, ds := range hw.Datastores {
		if ds.Capacity > 0 {
			free := int(ds.Free * 100 / ds.Capacity)
			if free < 25 {
				b.WriteString(fmt.Sprintf("%s: свободно %d%%\n", an.ds(ds.Name), free))
			}
		}
	}
	// сверка с гостями: номера назначаем ДО тревог, чтобы mask() знал все
	// имена ВМ (в текстах тревог они тоже бывают)
	var gb strings.Builder
	aiGuestsSection(&gb, pairs, an)
	// ВМ/хранилища, не попавшие в промпт (выключенные, без дефицита места),
	// всё равно вычищаются из тревог — без имени-номера, «(имя скрыто)»
	extra := make([]string, 0, len(hw.VMs)+len(hw.Datastores))
	for _, v := range hw.VMs {
		extra = append(extra, v.Name)
	}
	for _, d := range hw.Datastores {
		extra = append(extra, d.Name)
	}
	an.hideUnknown(extra)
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
			b.WriteString(trimRunes(an.mask(al), 120))
		}
		b.WriteString("\n")
	}
	b.WriteString(gb.String())
	return trimRunes(b.String(), 4000), an.legend()
}

// aiGuestsSection — блок «Сверка с гостями» для промптов ESXi и Hyper-V:
// по каждой ВМ с расхождением — показания хоста и гостя, среднее/пик за
// 3 дня, вердикты (переподписка, balloon/swap, молчание агента). Имена ВМ —
// через an (обезличивание, ainames.go).
func aiGuestsSection(b *strings.Builder, pairs []vmPair, an *aiNames) {
	var rows []string
	for _, p := range pairs {
		v := guestVerdicts(p)
		if len(v) == 0 && p.GuestCPU == 0 {
			continue // нет расхождений и нет данных гостя — строка не нужна
		}
		line := fmt.Sprintf(" - %s: хост ЦП %.0f%% (ср. 3 дн %.0f%%, пик %.0f%%)", an.vm(p.Name), p.HostCPU, p.AvgCPU, p.MaxCPU)
		if p.HostMem > 0 {
			line += fmt.Sprintf(", ОЗУ на хосте %.1f ГБ (%.0f%% ОЗУ хоста)", float64(p.HostMemMB)/1024, p.HostMem)
		}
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
	prompt, legend := aiEsxiPrompt(hw, ver, alerts, a.vmGuestPairs(rec, time.Now()))
	// одна живая задача на ref: повторная кнопка заменяет старую (в любом
	// состоянии — done/failed в очереди больше не нужны)
	a.queueAI(w, "esxi:"+rec.ID, prompt, legend, in.Force)
}

// aiHVPrompt — текст запроса для Hyper-V хоста: назначение vCPU/памяти,
// давление динамической памяти, сверка с гостями, тревоги. Ref = «hv:<id>».
// Имя хоста и имена ВМ наружу не уходят (обезличивание, ainames.go, 1.0.251);
// легенда с расшифровкой номеров возвращается для панели.
func aiHVPrompt(host, ver string, hv *report.HyperV, alerts []string, pairs []vmPair) (string, string) {
	an := newAINames()
	an.setHost(host)
	var b strings.Builder
	b.WriteString("По данным мониторинга хоста Hyper-V проанализируйте распределение вычислительных ресурсов между виртуальными машинами и подскажите оптимальную настройку. Ответьте по-русски, разделами: СВОДКА (2–3 предложения о хосте), ОЦЕНКА (переподписка и память с числами), СВЕРКА С ГОСТЯМИ (где хост спокоен, а внутри ВМ тормозит), УЗКИЕ МЕСТА (список проблем), РЕКОМЕНДАЦИИ (нумерованный список: какую ВМ ужимать или расширять и на сколько), ПРОГНОЗ (что будет при росте нагрузки). Данные мониторинга:\n\n")
	// 1.0.251: имя хоста наружу не уходит.
	meta := "Хост: Hyper-V"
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
			line := fmt.Sprintf(" - %s: %s · %.0f%% · %d · %.0f", an.vm(vm.Name), vm.State, vm.CPU, vm.VCPU, float64(vm.MemAssign)/(1<<30))
			if vm.MemStatus != "" && vm.MemStatus != "OK" {
				line += " (память: " + vm.MemStatus + ")"
			}
			b.WriteString(trimRunes(line, 160) + "\n")
		}
	}
	// сверка с гостями: номера назначаем ДО тревог — mask() должен знать
	// все имена ВМ (в текстах тревог они тоже бывают)
	var gb strings.Builder
	aiGuestsSection(&gb, pairs, an)
	// ВМ, не попавшие в список (за пределами первых 12), вычищаются
	// из тревог без номера — «(имя скрыто)»
	extra := make([]string, 0, len(hv.VMs))
	for _, vm := range hv.VMs {
		extra = append(extra, vm.Name)
	}
	an.hideUnknown(extra)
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
			b.WriteString(trimRunes(an.mask(al), 120))
		}
		b.WriteString("\n")
	}
	b.WriteString(gb.String())
	return trimRunes(b.String(), 4000), an.legend()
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
	prompt, legend := aiHVPrompt(rec.Hostname, ver, hv, alerts, a.vmGuestPairs(rec, time.Now()))
	a.queueAI(w, "hv:"+rec.ID, prompt, legend, in.Force)
}

// queueAI — общая постановка отчёта в канал (замена живой задачи на ref,
// «Пересобрать» стирает прошлый ответ). legend — расшифровка обезличенных
// номеров (ainames.go): хранится в AILegend рядом с ответом и показывается
// в панели под отчётом, в Google не отправляется.
func (a *App) queueAI(w http.ResponseWriter, ref, prompt, legend string, force bool) {
	for i, q := range a.ai {
		if q.Ref == ref {
			a.ai = append(a.ai[:i], a.ai[i+1:]...)
			break
		}
	}
	if force && a.data.AIMap != nil {
		delete(a.data.AIMap, ref)
	}
	if a.data.AILegend == nil {
		a.data.AILegend = map[string]string{}
	}
	if legend != "" {
		a.data.AILegend[ref] = legend
	} else {
		delete(a.data.AILegend, ref)
	}
	a.requestSave()
	q := &AIReq{ID: newID(), Kind: "report", Ref: ref, Text: prompt, State: "ready", Created: time.Now()}
	a.ai = append(a.ai, q)
	if len(a.ai) > aiQueueMax {
		a.ai = a.ai[len(a.ai)-aiQueueMax:]
	}
	writeJSON(w, map[string]interface{}{"ok": true, "id": q.ID, "ref": ref})
}
