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
func aiEsxiPrompt(hw *report.Hardware, ver string, alerts []string) string {
	var b strings.Builder
	b.WriteString("Ты — эксперт по виртуализации VMware vSphere. По данным мониторинга хоста ESXi оцени распределение вычислительных ресурсов и дай рекомендации. Строго по плану, без вступления; каждую часть начинай с новой строки заглавными, ровно так:\n" +
		"СВОДКА\nОЦЕНКА\nУЗКИЕ МЕСТА\nРЕКОМЕНДАЦИИ\nПРОГНОЗ\n" +
		"В СВОДКЕ — 2–3 предложения о хосте, в ОЦЕНКЕ — запас, потребление и переподписку с числами, в УЗКИЕ МЕСТА — список проблем, в РЕКОМЕНДАЦИИ — нумерованный список (какую ВМ ужимать/расширять и на сколько), в ПРОГНОЗ — что будет при росте нагрузки. Пиши по-русски.\n\n")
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
	return trimRunes(b.String(), 4000)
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
	prompt := aiEsxiPrompt(hw, ver, alerts)
	// одна живая задача на ref: повторная кнопка заменяет старую (в любом
	// состоянии — done/failed в очереди больше не нужны)
	ref := "esxi:" + rec.ID
	for i, q := range a.ai {
		if q.Ref == ref {
			a.ai = append(a.ai[:i], a.ai[i+1:]...)
			break
		}
	}
	// «Пересобрать»: прошлый отчёт убираем, иначе кнопка откроет старый
	if in.Force && a.data.AIMap != nil {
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
