package admin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// TestAIReportPrompt — запрос на разбор: заголовки плана отдельными строками,
// метаданные хоста, тревоги/команды/находки и свежий журнал, жёсткий лимит
// 4000 знаков (адресная строка Google).
func TestAIReportPrompt(t *testing.T) {
	now := time.Date(2026, 12, 15, 18, 30, 0, 0, time.Local)
	var journal []SecNote
	for i := 0; i < 20; i++ {
		journal = append(journal, SecNote{
			Time: now.Add(-time.Duration(i) * time.Minute), Sev: "warning", Kind: "lolbin",
			Text: fmt.Sprintf("запись-%02d: подозрительная команда certutil -urlcache", i),
		})
	}
	threats := []report.ThreatFinding{
		{Kind: "lolbin", Sev: "critical", Title: "подозрительная команда", Detail: "запуск mshta из w3wp"},
	}
	alerts := []string{"SRV-IMG: подозрительная команда: загрузка через certutil"}
	cmds := []*CommandLog{
		{ID: "c1", Action: "av-off", Created: now, Status: "done"},
	}
	p := aiReportPrompt("SRV-IMG", "Windows Server 2019", "1.0.163", journal, threats, alerts, cmds)
	for _, h := range []string{"ВЫВОД", "ХРОНОЛОГИЯ", "ИСТОЧНИК", "РАСПРОСТРАНЕНИЕ", "РЕКОМЕНДАЦИИ", "ИОК"} {
		if !strings.Contains(p, "\n"+h+"\n") {
			t.Errorf("заголовок %q не на отдельной строке:\n%s", h, p)
		}
	}
	for _, want := range []string{"SRV-IMG", "Windows Server 2019", "1.0.163", "Активные тревоги", "Находки правил", "av-off", "запись-00", "запись-13"} {
		if !strings.Contains(p, want) {
			t.Errorf("в запросе нет %q:\n%s", want, p)
		}
	}
	// журнал ограничен14 строками: 15-я и старше не уходят
	if strings.Contains(p, "запись-14") {
		t.Errorf("старые строки журнала не должны уходить: %q", p)
	}
	if n := len([]rune(p)); n > 4000 {
		t.Errorf("запрос %d знаков — Google не возьмёт длиннее 4000", n)
	}
}

// TestAgentAIReport — endpoint: собирает данные хоста и ставит задачу
// kind=report с ref «incident:<id>»; повтор заменяет живую задачу; ответ из
// Chrome сохраняется по ref; без данных — 400, нет агента — 404.
func TestAgentAIReport(t *testing.T) {
	a := newTestApp(t)
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-IMG",
		Report: &report.Report{OS: "Windows Server 2019", AgentVersion: "1.0.163"}}
	rec.Sec = &SecState{
		Last:    &report.SecReport{At: time.Now(), Threats: []report.ThreatFinding{{Kind: "lolbin", Sev: "critical", Title: "подозрительная команда", Detail: "certutil"}}},
		Journal: []SecNote{{Time: time.Now(), Sev: "critical", Kind: "lolbin", Text: "загрузка файла через certutil из w3wp"}},
	}
	rec.Commands = []*CommandLog{{ID: "c1", Action: "av-off", Created: time.Now(), Status: "done"}}
	a.agents["ag1"] = rec

	ask := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.apiAgentAIReport(w, httptest.NewRequest("POST", "/api/agents/"+id+"/ai-report", nil), id)
		return w
	}
	w := ask("ag1")
	if w.Code != 200 {
		t.Fatalf("ai-report: %d %s", w.Code, w.Body.String())
	}
	// повторная кнопка не плодит задачи
	if w = ask("ag1"); w.Code != 200 {
		t.Fatalf("повтор: %d %s", w.Code, w.Body.String())
	}
	var live []*AIReq
	for _, q := range a.ai {
		if q.Ref == "incident:ag1" && (q.State == "ready" || q.State == "sent") {
			live = append(live, q)
		}
	}
	if len(live) != 1 {
		t.Fatalf("живых задач с ref incident:ag1: %d, ждали 1", len(live))
	}
	q := live[0]
	if q.Kind != "report" || !strings.Contains(q.Text, "certutil") || !strings.Contains(q.Text, "ВЫВОД") {
		t.Fatalf("задача: kind=%q text=%.200s", q.Kind, q.Text)
	}

	// расширение забирает задачу — prompt уходит как есть
	w = httptest.NewRecorder()
	a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
	body := w.Body.String()
	if !strings.Contains(body, `"kind":"report"`) || !strings.Contains(body, "certutil") {
		t.Fatalf("pending: %s", body)
	}
	var pend struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pend); err != nil || pend.ID == "" {
		t.Fatalf("pending id: %q %v", body, err)
	}

	// ответ из Chrome → по ref в state
	w = httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/ai/result", bytes.NewBufferString(`{"id":"`+pend.ID+`","answer":"ВЫВОД\nАтака через IIS.","ok":true}`))
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiAIResult(w, r)
	if w.Code != 200 {
		t.Fatalf("result: %d %s", w.Code, w.Body.String())
	}
	if got := a.data.AIMap["incident:ag1"]; !strings.Contains(got, "Атака через IIS") {
		t.Fatalf("AIMap[incident:ag1] = %q", got)
	}

	// агент без данных безопасности — разбирать нечего
	a.agents["ag2"] = &AgentRec{ID: "ag2", Hostname: "EMPTY"}
	if w = ask("ag2"); w.Code != 400 {
		t.Fatalf("без данных: %d %s", w.Code, w.Body.String())
	}
	// нет агента
	if w = ask("nope"); w.Code != 404 {
		t.Fatalf("нет агента: %d %s", w.Code, w.Body.String())
	}
}

// TestAIReportForce — «Пересобрать»: {force:true} удаляет прошлый ответ из
// AIMap (иначе кнопка открывает старый отчёт), обычная кнопка ответ не трогает;
// задачи в очереди на ref всегда одна — повтор заменяет, а не дублирует.
func TestAIReportForce(t *testing.T) {
	a := newTestApp(t)
	rec := &AgentRec{ID: "ag1", Hostname: "SRV-IMG",
		Report: &report.Report{OS: "Windows Server 2019", AgentVersion: "1.0.163"}}
	rec.Sec = &SecState{
		Last:    &report.SecReport{At: time.Now()},
		Journal: []SecNote{{Time: time.Now(), Sev: "critical", Kind: "lolbin", Text: "certutil"}},
	}
	a.agents["ag1"] = rec
	a.data.AIMap = map[string]string{"incident:ag1": "старый отчёт"}

	ask := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/agents/ag1/ai-report", bytes.NewBufferString(body))
		a.apiAgentAIReport(w, r, "ag1")
		return w
	}
	if w := ask(`{}`); w.Code != 200 {
		t.Fatalf("обычная кнопка: %d %s", w.Code, w.Body.String())
	}
	if a.data.AIMap["incident:ag1"] == "" {
		t.Fatalf("обычная кнопка не должна удалять прошлый ответ")
	}
	if w := ask(`{"force":true}`); w.Code != 200 {
		t.Fatalf("force: %d %s", w.Code, w.Body.String())
	}
	if _, ok := a.data.AIMap["incident:ag1"]; ok {
		t.Fatalf("force должен удалить прошлый ответ: %q", a.data.AIMap["incident:ag1"])
	}
	n := 0
	for _, q := range a.ai {
		if q.Ref == "incident:ag1" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("задач с ref incident:ag1: %d, ждали 1", n)
	}
}
