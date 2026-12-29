package admin

import (
	"net/http"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// ---------------------------------------------------------------- Разбор заражения (ИИ)
//
// Кнопка «Разбор заражения (ИИ)» в карточке сервера: панель сама собирает
// журнал безопасности, активные тревоги, находки правил и последние команды
// хоста, строит запрос и ставит его в канал расширения Chrome (aipanel.go) —
// Google в режиме ИИ отвечает по плану (ВЫВОД / ХРОНОЛОГИЯ / ИСТОЧНИК /
// РАСПРОСТРАНЕНИЕ / РЕКОМЕНДАЦИИ / ИОК), ответ сохраняется по ref
// «incident:<agentId>», а панель собирает из него интерактивный HTML-отчёт
// (app.js: aiReportGo / aiReportModal). Наружу уходит только текст запроса —
// данные этого же хоста, без контекста остальных клиентов.

// aiReportPrompt — текст запроса для Google. Уходит в адресной строке
// Google (как kind=error в aipanel.go), поэтому жёстко ограничен: инструкция,
// метаданные, тревоги, команды и самые свежие строки журнала — в пределах
// 4000 знаков.
func aiReportPrompt(host, osName, ver string, journal []SecNote, threats []report.ThreatFinding, alerts []string, cmds []*CommandLog) string {
	var b strings.Builder
	b.WriteString("По данным журнала сервера разберите инцидент безопасности: откуда пришло заражение и как оно проходило. Ответьте по-русски разделами с заголовками на отдельных строках:\n" +
		"ВЫВОД\nХРОНОЛОГИЯ\nИСТОЧНИК\nРАСПРОСТРАНЕНИЕ\nРЕКОМЕНДАЦИИ\nИОК\n" +
		"В ХРОНОЛОГИИ — этапы по времени, в РЕКОМЕНДАЦИИ — нумерованный список, в ИОК — адреса, файлы и хеши. Данные журнала:\n\n")
	meta := "Сервер: " + host
	if osName != "" {
		meta += " (" + osName + ")"
	}
	if ver != "" {
		meta += ", агент " + ver
	}
	b.WriteString(meta + "\n")
	if len(alerts) > 0 {
		n := len(alerts)
		if n > 4 {
			n = 4
		}
		b.WriteString("Активные тревоги: ")
		for i, al := range alerts[:n] {
			if i > 0 {
				b.WriteString("; ")
			}
			b.WriteString(trimRunes(al, 120))
		}
		b.WriteString("\n")
	}
	if len(cmds) > 0 {
		b.WriteString("Последние команды администратора:\n")
		from := 0
		if len(cmds) > 6 {
			from = len(cmds) - 6
		}
		for _, cl := range cmds[from:] {
			line := " - " + cl.Action
			if cl.Arg != "" {
				line += " " + trimRunes(cl.Arg, 60)
			}
			line += " (" + cl.Status + ", " + cl.Created.Format("02.01 15:04") + ")\n"
			b.WriteString(line)
		}
	}
	if len(threats) > 0 {
		b.WriteString("Находки правил агента:\n")
		n := len(threats)
		if n > 5 {
			n = 5
		}
		for _, t := range threats[:n] {
			sev := "внимание"
			if t.Sev == "critical" {
				sev = "критично"
			}
			line := " - [" + sev + "] " + t.Kind + ": " + t.Title
			if t.Detail != "" {
				line += " — " + t.Detail
			}
			b.WriteString(trimRunes(line, 200) + "\n")
			// автоматическое расследование агента (1.0.288): вывод и первые факты
			if t.Verdict != "" {
				b.WriteString("   вывод агента: " + trimRunes(t.Verdict, 200) + "\n")
			}
			for i, f := range t.Facts {
				if i == 4 {
					break
				}
				b.WriteString("   • " + trimRunes(f, 160) + "\n")
			}
		}
	}
	if len(journal) > 0 {
		b.WriteString("Журнал безопасности (новые сверху):\n")
		n := len(journal)
		if n > 14 {
			n = 14
		}
		for _, note := range journal[:n] {
			sev := "ИНФО"
			switch note.Sev {
			case "critical":
				sev = "КРИТ"
			case "warning":
				sev = "ВНИМ"
			}
			line := " - " + note.Time.Format("02.01 15:04") + " [" + sev + "] " + note.Text
			b.WriteString(trimRunes(line, 220) + "\n")
		}
	}
	return trimRunes(b.String(), 4000)
}

// apiAgentAIReport: POST agents/{id}/ai-report — сбор данных хоста и
// постановка разбора заражения в очередь Google ИИ (канал aipanel.go).
// Ответ панели: {ok, id, ref}; готовый отчёт приходит в state.ai.answers
// по ref «incident:<agentId>».
func (a *App) apiAgentAIReport(w http.ResponseWriter, r *http.Request, agentID string) {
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
	now := time.Now()
	v := a.secViewLocked(rec, a.data.Settings, now)
	if v == nil || (len(v.Journal) == 0 && len(v.Threats) == 0) {
		writeErr(w, 400, "данных безопасности этого хоста пока нет — разбирать нечего")
		return
	}
	var alerts []string
	for _, al := range a.alerts {
		if al.Active && al.AgentID == rec.ID && !al.Approved && !strings.HasPrefix(al.Key, "call:") {
			alerts = append(alerts, al.Title)
		}
	}
	var cmds []*CommandLog
	if n := len(rec.Commands); n > 0 {
		from := n - 6
		if from < 0 {
			from = 0
		}
		cmds = rec.Commands[from:]
	}
	osName, ver := "", ""
	if rec.Report != nil {
		osName, ver = rec.Report.OS, rec.Report.AgentVersion
	}
	prompt := aiReportPrompt(rec.Hostname, osName, ver, v.Journal, v.Threats, alerts, cmds)

	// одна живая задача на ref: повторная кнопка заменяет старую (в любом
	// состоянии — done/failed в очереди больше не нужны)
	ref := "incident:" + rec.ID
	for i, q := range a.ai {
		if q.Ref == ref {
			a.ai = append(a.ai[:i], a.ai[i+1:]...)
			break
		}
	}
	// «Пересобрать»: прошлый отчёт убираем, иначе кнопка откроет старый,
	// а не свежий разбор
	if in.Force && a.data.AIMap != nil {
		delete(a.data.AIMap, ref)
		a.requestSave()
	}
	q := &AIReq{ID: newID(), Kind: "report", Ref: ref, Text: prompt, State: "ready", Created: now}
	a.ai = append(a.ai, q)
	if len(a.ai) > aiQueueMax {
		a.ai = a.ai[len(a.ai)-aiQueueMax:]
	}
	writeJSON(w, map[string]interface{}{"ok": true, "id": q.ID, "ref": ref})
}
