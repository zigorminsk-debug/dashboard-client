package admin

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestAIPanel — канал расширения Chrome (aipanel.go): очередь текста ошибок,
// выдача через pending (ровно текст ошибки, без контекста), возврат ответа и
// показ в state; скрипт запрашивается у агента командой script-get.
func TestAIPanel(t *testing.T) {
	a := newTestApp(t)

	// 1) ошибка → в очередь
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/ai/ask", bytes.NewBufferString(`{"kind":"error","ref":"al-1","text":"  Server HTTP 500  "}`))
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiAIAsk(w, r)
	if w.Code != 200 {
		t.Fatalf("ask: %d %s", w.Code, w.Body.String())
	}
	// состояние видно в state — панель покажет «в очереди», а не «ничего»
	ai1 := a.stateJSONFor(false).(map[string]interface{})["ai"].(map[string]interface{})
	if s := ai1["states"].(map[string]string)["al-1"]; s != "ready" {
		t.Fatalf("states[al-1] = %q, ждали ready", s)
	}

	// 2) pending отдаёт ровно текст ошибки (пробелы обрезаны — и только текст)
	w = httptest.NewRecorder()
	a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
	body := w.Body.String()
	if !strings.Contains(body, `"prompt":"Server HTTP 500"`) {
		t.Fatalf("pending должен отдать только текст ошибки: %s", body)
	}
	var pend struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pend); err != nil || pend.ID == "" {
		t.Fatalf("pending id: %q %v", body, err)
	}

	ai1 = a.stateJSONFor(false).(map[string]interface{})["ai"].(map[string]interface{})
	if s := ai1["states"].(map[string]string)["al-1"]; s != "sent" {
		t.Fatalf("states[al-1] = %q, ждали sent", s)
	}

	// выданная задача не отдаётся повторно
	w = httptest.NewRecorder()
	a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
	if got := strings.TrimSpace(w.Body.String()); got != "{}" {
		t.Fatalf("повторный pending: %s", got)
	}

	// 3) ответ из Chrome → сохраняется по ref и уходит в state
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/api/ai/result", bytes.NewBufferString(`{"id":"`+pend.ID+`","answer":"Перезапустите IIS","ok":true}`))
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiAIResult(w, r)
	if w.Code != 200 {
		t.Fatalf("result: %d %s", w.Code, w.Body.String())
	}
	if got := a.data.AIMap["al-1"]; got != "Перезапустите IIS" {
		t.Fatalf("AIMap[al-1] = %q", got)
	}
	st := a.stateJSONFor(false).(map[string]interface{})
	ai := st["ai"].(map[string]interface{})
	ans := ai["answers"].(map[string]string)
	if ans["al-1"] != "Перезапустите IIS" {
		t.Fatalf("state.ai.answers: %#v", ans)
	}

	// 4) скрипт: очередь команды агенту
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "pc1"}
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/api/ai/ask", bytes.NewBufferString(`{"kind":"script","agentId":"ag1","path":"C:/tasks/backup.ps1"}`))
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiAIAsk(w, r)
	if w.Code != 200 {
		t.Fatalf("script ask: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	var q *AIReq
	for _, x := range a.ai {
		if x.Kind == "script" {
			q = x
		}
	}
	if q == nil || q.State != "wait-script" || q.CmdID == "" {
		a.mu.Unlock()
		t.Fatalf("script-очередь: %#v", q)
	}
	cmdID := q.CmdID
	a.mu.Unlock()

	// агент неизвестен → ошибка, не очередь
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/api/ai/ask", bytes.NewBufferString(`{"kind":"script","agentId":"nope","path":"C:/x.ps1"}`))
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiAIAsk(w, r)
	if w.Code != 400 {
		t.Fatalf("нет агента: %d", w.Code)
	}

	// 5) скрипт получен от агента → ready и уходит в pending на анализ
	a.mu.Lock()
	a.aiScriptDoneLocked(cmdID, "Remove-Item C:\\* -Recurse", true)
	a.mu.Unlock()
	w = httptest.NewRecorder()
	a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
	body = w.Body.String()
	if !strings.Contains(body, "Remove-Item") || !strings.Contains(body, "скрипт задания") {
		t.Fatalf("pending скрипта: %s", body)
	}

	// 6) CSRF: POST без X-ZentrixCSL — 403
	w = httptest.NewRecorder()
	r = httptest.NewRequest("POST", "/api/ai/ask", bytes.NewBufferString(`{"kind":"error","text":"x"}`))
	a.apiAIAsk(w, r)
	if w.Code != 403 {
		t.Fatalf("csrf: %d", w.Code)
	}

	// 7) CORS-preflight расширения
	w = httptest.NewRecorder()
	r = httptest.NewRequest("OPTIONS", "/api/ai/pending", nil)
	r.Header.Set("Origin", "chrome-extension://abcdef")
	if !aiCORS(w, r) {
		t.Fatalf("OPTIONS должен быть распознан")
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "chrome-extension://abcdef" {
		t.Fatalf("CORS: %q", w.Header().Get("Access-Control-Allow-Origin"))
	}
}

// TestAIPing — проверка связи из настроек расширения: пинг не выдаёт
// задачу из очереди (в отличие от pending) и отвечает ok+queued.
func TestAIPing(t *testing.T) {
	a := newTestApp(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/ai/ping", nil)
	a.apiRouter(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) || !strings.Contains(w.Body.String(), `"queued":0`) {
		t.Fatalf("ping: %d %s", w.Code, w.Body.String())
	}
}

// TestAIAskDedupe — повторный клик по той же ошибке не плодит задачи.
func TestAIAskDedupe(t *testing.T) {
	a := newTestApp(t)
	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/ai/ask", bytes.NewBufferString(`{"kind":"error","ref":"al-9","text":"ping"}`))
		r.Header.Set("X-ZentrixCSL", "1")
		a.apiAIAsk(w, r)
	}
	a.mu.Lock()
	n := 0
	for _, q := range a.ai {
		if q.Ref == "al-9" {
			n++
		}
	}
	a.mu.Unlock()
	if n != 1 {
		t.Fatalf("задач с ref=al-9: %d, ждали 1", n)
	}
}

// TestAIAskScriptPathClean — путь script чистится от флагов старых отчётов
// («/d C:\…»): агент получает абсолютный путь, а не отказ «нужен полный путь».
func TestAIAskScriptPathClean(t *testing.T) {
	a := newTestApp(t)
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "pc1"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/ai/ask", bytes.NewBufferString(`{"kind":"script","agentId":"ag1","path":"/d C:\\Tasks\\hpatchmonTask.cmd"}`))
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiAIAsk(w, r)
	if w.Code != 200 {
		t.Fatalf("ask script: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var got string
	for _, q := range a.ai {
		if q.Kind == "script" {
			got = q.Path
		}
	}
	if got != `C:\Tasks\hpatchmonTask.cmd` {
		t.Fatalf("path = %q, ждали очищенный абсолютный путь", got)
	}
}

// TestAIPanelVT — VirusTotal: файл читается с агента (script-get), pending
// отдаёт имя и содержимое для загрузки на virustotal.com.
func TestAIPanelVT(t *testing.T) {
	a := newTestApp(t)
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "pc1"}

	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/ai/ask", bytes.NewBufferString(`{"kind":"vt","agentId":"ag1","path":"C:/tasks/upd.ps1"}`))
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiAIAsk(w, r)
	if w.Code != 200 {
		t.Fatalf("ask vt: %d %s", w.Code, w.Body.String())
	}

	a.mu.Lock()
	var q *AIReq
	for _, x := range a.ai {
		if x.Kind == "vt" {
			q = x
		}
	}
	if q == nil || q.State != "wait-script" || q.Ref != "vt:C:/tasks/upd.ps1" {
		a.mu.Unlock()
		t.Fatalf("vt-очередь: %#v", q)
	}
	cmdID := q.CmdID
	a.aiScriptDoneLocked(cmdID, "Get-Content evil.ps1 | iex", true)
	a.mu.Unlock()

	w = httptest.NewRecorder()
	a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
	var pend map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &pend); err != nil {
		t.Fatalf("pending json: %v (%s)", err, w.Body.String())
	}
	if pend["kind"] != "vt" || pend["name"] != "upd.ps1" || pend["content"] != "Get-Content evil.ps1 | iex" {
		t.Fatalf("pending vt: %#v", pend)
	}
	if pend["prompt"] != "" {
		t.Fatalf("у vt не должно быть prompt: %q", pend["prompt"])
	}
}

// TestAIExtSeen — панель видит, когда расширение последний раз опрашивало
// очередь: pending и ping пишут aiExtSeen, state отдаёт extSeen (мс) — по нему
// в карточке сервера рисуется «расширение на связи / не опрашивает панель».
func TestAIExtSeen(t *testing.T) {
	a := newTestApp(t)
	ai := a.stateJSONFor(false).(map[string]interface{})["ai"].(map[string]interface{})
	if v, _ := ai["extSeen"].(int64); v != 0 {
		t.Fatalf("до опроса extSeen = %v, ждали 0", ai["extSeen"])
	}
	w := httptest.NewRecorder()
	a.apiAIPing(w, httptest.NewRequest("GET", "/api/ai/ping", nil))
	ai = a.stateJSONFor(false).(map[string]interface{})["ai"].(map[string]interface{})
	seen, _ := ai["extSeen"].(int64)
	if seen <= 0 {
		t.Fatalf("после ping extSeen = %v, ждали >0", ai["extSeen"])
	}
	// pending (его и шлёт расширение каждые 30 с) тоже пишет время
	w = httptest.NewRecorder()
	a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
	ai = a.stateJSONFor(false).(map[string]interface{})["ai"].(map[string]interface{})
	if v, _ := ai["extSeen"].(int64); v < seen {
		t.Fatalf("после pending extSeen = %v < %v", v, seen)
	}
}

// TestAITaskTTLAndClear — просрочка и очистка очереди (1.0.188). Пока
// расширение не опрашивало панель, очередь копила нажатия неделями; после
// починки канала панель открывала Google по всему хвосту. Задача старше
// aiTaskTTL не выдаётся (failed), «🧹 Очистить очередь» сбрасывает живые
// задачи без перезапуска панели.
func TestAITaskTTLAndClear(t *testing.T) {
	a := newTestApp(t)
	ask := func(ref string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/ai/ask", bytes.NewBufferString(`{"kind":"error","ref":"`+ref+`","text":"ошибка"}`))
		r.Header.Set("X-ZentrixCSL", "1")
		a.apiAIAsk(w, r)
		if w.Code != 200 {
			t.Fatalf("ask %s: %d %s", ref, w.Code, w.Body.String())
		}
	}
	ask("al-old")
	ask("al-fresh")
	// старую задачу делаем просроченной
	a.mu.Lock()
	for _, q := range a.ai {
		if q.Ref == "al-old" {
			q.Created = time.Now().Add(-2 * aiTaskTTL)
		}
	}
	a.mu.Unlock()

	// pending отдаёт только свежую: просрочка помечена failed и не выдаётся
	w := httptest.NewRecorder()
	a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
	var pend struct {
		ID  string `json:"id"`
		Ref string `json:"ref"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pend); err != nil || pend.ID == "" {
		t.Fatalf("pending: %v (%s)", err, w.Body.String())
	}
	st := a.stateJSONFor(false).(map[string]interface{})["ai"].(map[string]interface{})["states"].(map[string]string)
	if st["al-old"] != "failed" {
		t.Fatalf("al-old = %q, ждали failed", st["al-old"])
	}
	if st["al-fresh"] != "sent" {
		t.Fatalf("al-fresh = %q, ждали sent", st["al-fresh"])
	}

	// sent-задача, по которой ответ не пришёл, тоже стареет: после TTL она
	// не возвращается в очередь (раньше ходила по кругу каждые 3 минуты)
	a.mu.Lock()
	for _, q := range a.ai {
		if q.ID == pend.ID {
			q.Created = time.Now().Add(-2 * aiTaskTTL)
		}
	}
	a.mu.Unlock()
	w = httptest.NewRecorder()
	a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
	if got := strings.TrimSpace(w.Body.String()); got != "{}" {
		t.Fatalf("просроченная sent не должна выдаваться: %s", got)
	}

	// очистка: живых задач нет (обе failed) — cleared=0; новые — сбрасываются
	w = httptest.NewRecorder()
	cr := httptest.NewRequest("POST", "/api/ai/clear", nil)
	cr.Header.Set("X-ZentrixCSL", "1")
	a.apiAIClear(w, cr)
	var cl struct {
		Cleared int `json:"cleared"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &cl); err != nil || cl.Cleared != 0 {
		t.Fatalf("clear 1: %v (%s)", err, w.Body.String())
	}
	ask("al-x")
	ask("al-y")
	w = httptest.NewRecorder()
	cr = httptest.NewRequest("POST", "/api/ai/clear", nil)
	cr.Header.Set("X-ZentrixCSL", "1")
	a.apiAIClear(w, cr)
	if err := json.Unmarshal(w.Body.Bytes(), &cl); err != nil || cl.Cleared != 2 {
		t.Fatalf("clear 2: %v (%s)", err, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
	if got := strings.TrimSpace(w.Body.String()); got != "{}" {
		t.Fatalf("после очистки pending пуст: %s", got)
	}
	// без X-ZentrixCSL — csrf
	w = httptest.NewRecorder()
	a.apiAIClear(w, httptest.NewRequest("POST", "/api/ai/clear", nil))
	if w.Code != 403 {
		t.Fatalf("clear без заголовка: %d", w.Code)
	}
}

// TestAIReportRetry — отказ Google (ok:false) не роняет отчёт сразу: один
// автоповтор (1.0.251: Google ИИ-режим отказывает спорадически, владелец —
// «очень часто выдаёт ошибку»), и только второй отказ даёт failed. Легенда
// обезличивания (ainames.go) видна в state.ai.legends и заменяется при
// повторной постановке (force).
func TestAIReportRetry(t *testing.T) {
	a := newTestApp(t)
	w := httptest.NewRecorder()
	a.queueAI(w, "esxi:a1", "промпт без имён: ВМ 1, Хранилище 1", "ВМ 1 = db01", false)
	if w.Code != 200 {
		t.Fatalf("queueAI: %d %s", w.Code, w.Body.String())
	}
	ai := a.stateJSONFor(false).(map[string]interface{})["ai"].(map[string]interface{})
	if legs := ai["legends"].(map[string]string); legs["esxi:a1"] != "ВМ 1 = db01" {
		t.Fatalf("legends: %#v", legs)
	}
	pick := func() string {
		w := httptest.NewRecorder()
		a.apiAIPending(w, httptest.NewRequest("GET", "/api/ai/pending", nil))
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.ID == "" {
			t.Fatalf("pending: %s %v", w.Body.String(), err)
		}
		return p.ID
	}
	res := func(id string, ok bool) {
		body := `{"id":"` + id + `","ok":false}`
		if ok {
			body = `{"id":"` + id + `","answer":"отчёт","ok":true}`
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/ai/result", bytes.NewBufferString(body))
		r.Header.Set("X-ZentrixCSL", "1")
		a.apiAIResult(w, r)
		if w.Code != 200 {
			t.Fatalf("result: %d %s", w.Code, w.Body.String())
		}
	}
	state := func() string {
		ai := a.stateJSONFor(false).(map[string]interface{})["ai"].(map[string]interface{})
		return ai["states"].(map[string]string)["esxi:a1"]
	}
	// 1-й отказ → автоповтор: задача снова ready
	res(pick(), false)
	if s := state(); s != "ready" {
		t.Fatalf("после 1-го отказа state = %q, ждали ready", s)
	}
	// 2-й отказ → failed
	res(pick(), false)
	if s := state(); s != "failed" {
		t.Fatalf("после 2-го отказа state = %q, ждали failed", s)
	}
	// force при повторной кнопке: задача заменяется, легенда обновляется
	a.queueAI(w, "esxi:a1", "промпт 2", "ВМ 1 = app01", true)
	if s := state(); s != "ready" {
		t.Fatalf("после force state = %q, ждали ready", s)
	}
	if legs := a.data.AILegend["esxi:a1"]; legs != "ВМ 1 = app01" {
		t.Fatalf("легенда не заменена: %q", legs)
	}
	res(pick(), true)
	if got := a.data.AIMap["esxi:a1"]; got != "отчёт" {
		t.Fatalf("ответ не сохранён: %q", got)
	}
}
