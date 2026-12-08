package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// TestHelpCallSession (1.0.81): заявка запоминает сеанс позвавшего — воркер
// удалённого управления должен работать в его сеансе, а не в любой первой
// сессии (на RDP-сервере часто отсоединённая консоль: кадр замирал, ввод
// пропадал).
func TestHelpCallSession(t *testing.T) {
	// This test stages a synthetic (user, sid) pair; the live-session check
	// would reject it on Windows CI, so stub the source (as on non-Windows).
	oldSessions := stageSessions
	stageSessions = func() ([]winapi.Session, bool) {
		return []winapi.Session{{ID: 7, User: `ДОМ\иван`, State: "active"}}, true
	}
	defer func() { stageSessions = oldSessions }()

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
	// сама заявка в очереди отчёта должна нести SID — сервер сохраняет его
	// в тревоге и выбирает сеанс только по нему
	a.mu.Lock()
	var calls []report.AssistCall
	calls = append(calls, a.queue...)
	a.mu.Unlock()
	if len(calls) != 1 || calls[0].SessionID != 7 {
		t.Fatalf("заявка в отчёте без SID: %+v", calls)
	}
}

// TestHelpStageSIDMissing: заявка без sid от launch-скрипта (старый агент) не
// должна уходить с нулевым SID, из-за которого сервер выбирал бы сеанс
// наугад. Здесь проверяется только то, что клиент /call отклоняет заявку,
// не привязанную к staging.
func TestHelpStageSIDMissing(t *testing.T) {
	a := newAssist(t.TempDir())
	// /call без предварительного /stage (нет nonce) — отказ
	w := assistDo(t, a, "POST", "/call", `{"nonce":"","text":"x","phone":""}`, true)
	if w.Code == 200 {
		t.Fatalf("пустой nonce принят: %s", w.Body.String())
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
	rep := hm.apply(&report.HelpReply{Sid: "s1", TargetUser: `DOM\ivanov`, ScreenOn: true})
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

// TestHelpTargetBinding: воркеру нельзя оставить чужой сеанс, если сервер
// сменил пользователя для той же сессии помощи, и нельзя запустить воркер
// по устаревшему SID после переключения заявки.
func TestHelpTargetBinding(t *testing.T) {
	hm := newHelpManager()
	hm.launch = func(string) {}

	// 1. Ответ старого воркера без цели отклоняется.
	if hm.workerRegister("old") {
		t.Fatal("зарегистрировался воркер без привязанной цели")
	}

	// 2. Сессия с целью: воркер работает.
	_ = hm.apply(&report.HelpReply{Sid: "s1", TargetUser: `HARVEST\z_igor`, TargetSession: 8, ScreenOn: true})
	if !hm.workerRegister("s1") {
		t.Fatal("воркер не зарегистрировался в своей сессии")
	}
	if _, _, stop, _, _ := hm.workerPoll("s1"); stop {
		t.Fatal("воркеру приказано остановиться посреди сессии")
	}

	// 3. Тот же sid, но сервер назвал другого пользователя (заявка
	// переключилась или SID переиспользован): старая цель забывается.
	_ = hm.apply(&report.HelpReply{Sid: "s1", TargetUser: `HARVEST\o.danilevich`, TargetSession: 9, ScreenOn: true})
	if !hm.workerRegister("s1") {
		t.Fatal("новый воркер не зарегистрировался после смены цели")
	}
	if _, _, stop, _, _ := hm.workerPoll("s1"); stop {
		t.Fatal("новый воркер получил stop сразу после смены цели")
	}

	// 4. SID другой (пока сервер не подтвердил цель) — регистрация чужого
	// воркера невозможна.
	if hm.workerRegister("s1-old") {
		t.Fatal("зарегистрировался воркер с неизвестным sid")
	}

	// 5. Пустая цель (ответ без TargetUser, например старый сервер) —
	// регистрация и опрос запрещены: fail-closed.
	hm.mu.Lock()
	hm.sess = &helpSession{sid: "s2"}
	hm.mu.Unlock()
	if hm.workerRegister("s2") {
		t.Fatal("воркер зарегистрировался без имени пользователя")
	}
	if _, _, stop, _, _ := hm.workerPoll("s2"); !stop {
		t.Fatal("воркер без цели не получил stop")
	}

	// 6. Конец сессии: регистрация больше не проходит.
	_ = hm.apply(&report.HelpReply{Sid: "s1", End: true})
	if hm.workerRegister("s1") {
		t.Fatal("воркер зарегистрировался после окончания сессии")
	}
}

// TestStagePairOK: заявка принимается только с парой «SID ↔ пользователь»,
// которая реально есть в живых сеансах. SID, переиспользованный другим
// пользователем, и выдуманная пара отклоняются; без SID проверки нет.
func TestStagePairOK(t *testing.T) {
	ss := []winapi.Session{
		{ID: 8, User: `HARVEST\z_igor`, State: "active"},
		{ID: 9, User: `HARVEST\o.danilevich`, State: "active"},
	}
	if !stagePairOK(ss, 8, `HARVEST\z_igor`) {
		t.Fatal("верная пара отклонена")
	}
	if !stagePairOK(ss, 8, `harvest\Z_IGOR`) {
		t.Fatal("регистр имени должен игнорироваться")
	}
	if stagePairOK(ss, 8, `HARVEST\o.danilevich`) {
		t.Fatal("чужой пользователь на SID 8 прошёл")
	}
	if stagePairOK(ss, 99, `HARVEST\z_igor`) {
		t.Fatal("несуществующий SID прошёл")
	}
	if stagePairOK(ss, 0, `HARVEST\z_igor`) {
		t.Fatal("SID 0 не должен проходить проверку пары")
	}
	if stagePairOK(ss, 8, "") {
		t.Fatal("пустой пользователь прошёл")
	}
}

// TestAssistStageRejectsMismatchedPair: служба отклоняет /stage с парой,
// которой нет в живых сеансах (подделанный или устаревший SID), и пускает
// корректную пару; assistPost несёт текст ошибки службы наружу.
func TestAssistStageRejectsMismatchedPair(t *testing.T) {
	old := stageSessions
	stageSessions = func() ([]winapi.Session, bool) {
		return []winapi.Session{{ID: 8, User: `HARVEST\z_igor`, State: "active"}}, true
	}
	defer func() { stageSessions = old }()

	a := newAssist(t.TempDir())
	// чужой пользователь на чужом SID — отказ
	w := assistDo(t, a, "POST", "/stage",
		`{"nonce":"aaaaaaaaaaaaaaaa","user":"HARVEST\\o.danilevich","shot":"","w":0,"h":0,"sid":8}`, true)
	if w.Code != 400 {
		t.Fatalf("подделанная пара: код %d, ждём 400: %s", w.Code, w.Body.String())
	}
	// корректная пара — принята
	w = assistDo(t, a, "POST", "/stage",
		`{"nonce":"bbbbbbbbbbbbbbbb","user":"HARVEST\\z_igor","shot":"","w":0,"h":0,"sid":8}`, true)
	if w.Code != 200 {
		t.Fatalf("верная пара: код %d: %s", w.Code, w.Body.String())
	}
	// sid=0 (старый запускач) — проверки нет, заявка проходит
	w = assistDo(t, a, "POST", "/stage",
		`{"nonce":"cccccccccccccccc","user":"HARVEST\\z_igor","shot":"","w":0,"h":0,"sid":0}`, true)
	if w.Code != 200 {
		t.Fatalf("sid=0: код %d: %s", w.Code, w.Body.String())
	}
	// WTS недоступен — проверки нет (fail-open здесь, запуск всё равно
	// fail-closed по PickConsentedSession)
	stageSessions = func() ([]winapi.Session, bool) { return nil, false }
	w = assistDo(t, a, "POST", "/stage",
		`{"nonce":"dddddddddddddddd","user":"HARVEST\\kto_to","shot":"","w":0,"h":0,"sid":77}`, true)
	if w.Code != 200 {
		t.Fatalf("WTS недоступен: код %d: %s", w.Code, w.Body.String())
	}
}

// TestAssistErrText: текст ошибки службы доходит до запускача (иначе пользователь
// видит только «код 400» без причины).
func TestAssistErrText(t *testing.T) {
	if got := assistErrText([]byte(`{"error":"сеанс не совпадает"}`)); got != "сеанс не совпадает" {
		t.Fatalf("JSON error: %q", got)
	}
	if got := assistErrText([]byte("  внутренняя ошибка  ")); got != "внутренняя ошибка" {
		t.Fatalf("plain text: %q", got)
	}
	if got := assistErrText(nil); got != "" {
		t.Fatalf("пусто: %q", got)
	}
}

// TestWorkerErrDue: когда воркер повторно шлёт одну и ту же ошибку — сразу
// при смене текста, иначе не чаще workerErrRepeat.
func TestWorkerErrDue(t *testing.T) {
	now := time.Now()
	if workerErrDue("", time.Time{}, now, "") {
		t.Fatal("пустая ошибка не должна отправляться")
	}
	if !workerErrDue("", time.Time{}, now, "снять экран не удалось") {
		t.Fatal("новый текст должен отправиться сразу")
	}
	if workerErrDue("снять экран не удалось", now, now.Add(time.Second), "снять экран не удалось") {
		t.Fatal("тот же текст отправился раньше срока")
	}
	if !workerErrDue("снять экран не удалось", now, now.Add(workerErrRepeat), "снять экран не удалось") {
		t.Fatal("тот же текст не повторился в срок")
	}
	if !workerErrDue("старая", now, now.Add(time.Second), "новая") {
		t.Fatal("смена текста должна отправиться сразу")
	}
}

// TestWorkerFailAndFrameClear: ошибка захвата/отправки кадра от воркера
// попадает в отчёт (панель её покажет), чужой sid её не пишет, а принятый
// кадр причину очищает.
func TestWorkerFailAndFrameClear(t *testing.T) {
	hm := newHelpManager()
	hm.launch = func(string) {}
	_ = hm.apply(&report.HelpReply{Sid: "s1", TargetUser: `HARVEST\z_igor`, TargetSession: 21, ScreenOn: true})

	// ошибка от воркера — в отчёт
	hm.workerFail("s1", "  снять экран не удалось: GetDC  ")
	rep := hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	if rep == nil || rep.WorkerErr == "" || !strings.Contains(rep.WorkerErr, "GetDC") {
		t.Fatalf("ошибка воркера не дошла до отчёта: %+v", rep)
	}

	// чужой/устаревший sid не пишет причину в чужую сессию
	hm.workerFail("s1-old", "чужая ошибка")
	hm.workerFail("", "без sid")
	rep = hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	if rep == nil || strings.Contains(rep.WorkerErr, "чужая") {
		t.Fatalf("ошибка чужого воркера прошла: %+v", rep)
	}

	// частые повторы того же текста ограничены (rate limit раз в минуту)
	hm.workerFail("s1", "снять экран не удалось: BitBlt")
	rep = hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	if rep == nil || !strings.Contains(rep.WorkerErr, "GetDC") {
		t.Fatalf("повтор перезаписал причину раньше срока: %+v", rep)
	}

	// принятый кадр — проблема устранена, причина очищена
	hm.workerFrame("s1", "ZmFtZQ==", 160, 90)
	rep = hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	if rep == nil || rep.WorkerErr != "" {
		t.Fatalf("причина не очистилась после кадра: %+v", rep)
	}
	if rep.Screen != "ZmFtZQ==" {
		t.Fatalf("кадр не ушёл в отчёт: %+v", rep)
	}

	// после окончания сессии ошибка не принимается
	hm.apply(&report.HelpReply{Sid: "s1", End: true})
	hm.workerFail("s1", "ошибка после конца")
	if hm.sess != nil && hm.sess.lastErr != "" {
		t.Fatal("ошибка записана после окончания сессии")
	}
}

// TestHelpErrEndpoint: POST /help/err принимает причину от воркера и несут
// её в отчёте; битое тело — 400.
func TestHelpErrEndpoint(t *testing.T) {
	a := newAssist(t.TempDir())
	hm := newHelpManager()
	hm.launch = func(string) {}
	a.help = hm
	_ = hm.apply(&report.HelpReply{Sid: "s1", TargetUser: `HARVEST\z_igor`, TargetSession: 21, ScreenOn: true})

	w := assistDo(t, a, "POST", "/help/err",
		`{"sid":"s1","err":"снять экран не удалось: GetDIBits"}`, true)
	if w.Code != 200 {
		t.Fatalf("err: код %d: %s", w.Code, w.Body.String())
	}
	rep := hm.apply(&report.HelpReply{Sid: "s1", ScreenOn: true})
	if rep == nil || !strings.Contains(rep.WorkerErr, "GetDIBits") {
		t.Fatalf("причина не в отчёте: %+v", rep)
	}
	// битое тело
	w = assistDo(t, a, "POST", "/help/err", `{`, true)
	if w.Code != 400 {
		t.Fatalf("битое тело: код %d", w.Code)
	}
	// пустая причина
	w = assistDo(t, a, "POST", "/help/err", `{"sid":"s1","err":"  "}`, true)
	if w.Code != 400 {
		t.Fatalf("пустая причина: код %d", w.Code)
	}
	// неизвестный sid — молча игнорируется (200), в чужую сессию не пишем
	w = assistDo(t, a, "POST", "/help/err", `{"sid":"нет","err":"x"}`, true)
	if w.Code != 200 {
		t.Fatalf("неизвестный sid: код %d", w.Code)
	}
	if hm.sess.lastErr != "" && strings.Contains(hm.sess.lastErr, "x") {
		t.Fatal("ошибка неизвестного sid записалась")
	}
}
