package agent

import (
	"encoding/json"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// TestHelpCallSession (1.0.81): заявка запоминает сеанс позвавшего — воркер
// удалённого управления должен работать в его сеансе, а не в любой первой
// сессии (на RDP-сервере часто отсоединённая консоль: кадр замирал, ввод
// пропадал).
func TestHelpCallSession(t *testing.T) {
	a := newAssist(t.TempDir())
	w := assistDo(t, a, "POST", "/stage", `{"nonce":"aaaaaaaaaaaaaaaa","user":"ДОМ\\иван","shot":"","w":0,"h":0,"sid":7}`, true)
	if w.Code != 200 {
		t.Fatalf("stage: %d %s", w.Code, w.Body.String())
	}
	if got := a.lastCallSession(); got != 0 {
		t.Fatalf("до заявки сеанс %d, ждём 0", got)
	}
	w = assistDo(t, a, "POST", "/call", `{"nonce":"aaaaaaaaaaaaaaaa","text":"Не печатает принтер","phone":"291234567"}`, true)
	if w.Code != 200 {
		t.Fatalf("call: %d %s", w.Code, w.Body.String())
	}
	if got := a.lastCallSession(); got != 7 {
		t.Fatalf("сеанс позвавшего: %d, ждём 7", got)
	}
}

// helpPoll parses the worker's poll answer.
func helpPoll(t *testing.T, a *Assist, sid string) (capture bool, inputs []report.InputEvent, stop bool) {
	t.Helper()
	w := assistDo(t, a, "GET", "/help/poll?sid="+sid, "", false)
	if w.Code != 200 {
		t.Fatalf("poll: %d %s", w.Code, w.Body.String())
	}
	var r struct {
		Capture bool                `json:"capture"`
		Inputs  []report.InputEvent `json:"inputs"`
		Stop    bool                `json:"stop"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatalf("poll json: %v", err)
	}
	return r.Capture, r.Inputs, r.Stop
}

// TestHelpStreamLoop (1.0.81): сквозной цикл «отчёт → reply → воркер → кадр».
// Регресс: кадр приходил один и замирал, ввод не доходил до воркера.
func TestHelpStreamLoop(t *testing.T) {
	a := newAssist(t.TempDir())
	hm := newHelpManager()
	hm.launch = func(string) {} // тест не порождает реальный процесс
	a.help = hm

	// сервер активирует сессию: агент отвечает Active, воркер регистрируется
	rep := hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	if rep == nil || !rep.Active {
		t.Fatal("сессия не активирована")
	}
	if w := assistDo(t, a, "POST", "/help/register", `{"sid":"s1"}`, true); w.Code != 200 {
		t.Fatalf("register: %d", w.Code)
	}
	if capture, _, stop := helpPoll(t, a, "s1"); !capture || stop {
		t.Fatalf("первый poll: capture=%v stop=%v", capture, stop)
	}

	// кадр 1: воркер снимает и возвращает; сессия продолжает просить новый
	pushFrame := func(name string) {
		t.Helper()
		w := assistDo(t, a, "POST", "/help/frame",
			`{"sid":"s1","screen":"`+name+`","w":160,"h":90}`, true)
		if w.Code != 200 {
			t.Fatalf("frame: %d %s", w.Code, w.Body.String())
		}
	}
	pushFrame("f1")
	rep = hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	if rep == nil || rep.Screen != "f1" || rep.ScreenW != 160 {
		t.Fatalf("кадр 1 не ушёл в отчёт: %+v", rep)
	}

	// кадр 2: поток продолжается — кадр не «замерзает» после первого
	if _, _, stop := helpPoll(t, a, "s1"); stop {
		t.Fatal("воркеру приказано остановиться посреди сессии")
	}
	pushFrame("f2")
	rep = hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	if rep == nil || rep.Screen != "f2" {
		t.Fatalf("кадр 2 не ушёл в отчёт (поток замер): %+v", rep)
	}

	// ввод с сервера доходит до воркера и списывается один раз
	_ = hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true,
		Inputs: []report.InputEvent{{Kind: "click", X: 10, Y: 20}}})
	_, inputs, _ := helpPoll(t, a, "s1")
	if len(inputs) != 1 || inputs[0].Kind != "click" || inputs[0].X != 10 {
		t.Fatalf("ввод не дошёл до воркера: %+v", inputs)
	}
	if _, inputs, _ := helpPoll(t, a, "s1"); len(inputs) != 0 {
		t.Fatalf("ввод продублировался: %+v", inputs)
	}

	// конец сессии: воркер получает stop
	_ = hm.apply(&report.HelpReply{Sid: "s1", End: true})
	if _, _, stop := helpPoll(t, a, "s1"); !stop {
		t.Fatal("воркер не остановлен в конце сессии")
	}
}

// TestWorkerSessionGone (1.0.82): воркер перезапускается только когда ЕГО
// сеанс мёртв или молчит. Регресс 1.0.81: ensureWorker сравнивал сеанс воркера
// с «самым свежим» по PickSession — при двух сеансах выбор мигал между циклами
// отчёта, воркер перезапускался каждые ~2 с и ни разу не успевал снять кадр.
func TestWorkerSessionGone(t *testing.T) {
	consoleOff := winapi.Session{ID: 0, User: "DOM\\admin", State: "disconnected"}
	rdpA := winapi.Session{ID: 2, User: "DOM\\ivanov", State: "active", IdleSec: 10}
	rdpB := winapi.Session{ID: 3, User: "DOM\\petrov", State: "active", IdleSec: 5000}
	if workerSessionGone([]winapi.Session{rdpA, rdpB}, 2) {
		t.Fatal("живой сеанс воркера посчитан мёртвым (перехват «свежести»)")
	}
	if !workerSessionGone([]winapi.Session{consoleOff, rdpB}, 0) {
		t.Fatal("отсоединённый сеанс воркера посчитан живым")
	}
	if !workerSessionGone([]winapi.Session{rdpA}, 9) {
		t.Fatal("несуществующий сеанс посчитан живым")
	}
	if !workerSessionGone([]winapi.Session{rdpA}, 0) {
		t.Fatal("сеанс 0 посчитан живым")
	}
}

// TestHelpWorkerErrRateLimited: ошибка запуска пишется раз в минуту, панель
// видит её в отчёте.
func TestHelpWorkerErrRateLimited(t *testing.T) {
	hm := newHelpManager()
	hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	hm.mu.Lock()
	hm.setErrLocked("ошибка А")
	hm.setErrLocked("ошибка Б")
	err1 := hm.sess.lastErr
	hm.mu.Unlock()
	if err1 != "ошибка А" {
		t.Fatalf("первая ошибка потеряна: %q", err1)
	}
	rep := hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	if rep == nil || rep.WorkerErr != "ошибка А" {
		t.Fatalf("ошибка не ушла в отчёт: %+v", rep)
	}
	if rep.Worker {
		t.Fatal("воркер ещё не регистрировался, но Worker=true")
	}
}
