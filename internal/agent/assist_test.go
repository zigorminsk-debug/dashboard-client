package agent

// Тесты «позвать администратора» (assist.go): приёмник заявок (stage/call),
// очередь отчёта и её границы. Handler вызывается напрямую с Host
// «127.0.0.1:0» (пока Loop не запущен, порт 0 и проверка Host проходит);
// настоящий слушатель — в TestAssistLoopBind.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func assistJPEG(t *testing.T) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	for x := 0; x < 4; x++ {
		for y := 0; y < 4; y++ {
			img.SetRGBA(x, y, color.RGBA{200, 30, 40, 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func assistDo(t *testing.T, a *Assist, method, path, body string, hdr bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1:0"+path, strings.NewReader(body))
	if hdr {
		req.Header.Set(assistHeader, "1")
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	return w
}

func TestAssistStageAndCall(t *testing.T) {
	dir := t.TempDir()
	a := newAssist(dir)
	shot := assistJPEG(t)
	// снимок принимается только с заголовком страницы заявок
	w := assistDo(t, a, "POST", "/stage", fmt.Sprintf(`{"nonce":"aaaaaaaaaaaaaaaa","user":"ДОМИНА\\иван","shot":"%s","w":800,"h":600}`, shot), false)
	if w.Code != 403 {
		t.Fatalf("stage без заголовка: %d", w.Code)
	}
	w = assistDo(t, a, "POST", "/stage", fmt.Sprintf(`{"nonce":"aaaaaaaaaaaaaaaa","user":"ДОМИНА\\иван","shot":"%s","w":800,"h":600}`, shot), true)
	if w.Code != 200 {
		t.Fatalf("stage: %d %s", w.Code, w.Body.String())
	}
	// страница знает, что снимок готов
	w = assistDo(t, a, "GET", "/info?n=aaaaaaaaaaaaaaaa", "", false)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"shot":true`) {
		t.Fatalf("info: %d %s", w.Code, w.Body.String())
	}
	// заявка с текстом уходит в очередь вместе со снимком
	w = assistDo(t, a, "POST", "/call", `{"nonce":"aaaaaaaaaaaaaaaa","text":"Не печатает принтер","phone":"291234567","attach":true}`, true)
	if w.Code != 200 {
		t.Fatalf("call: %d %s", w.Code, w.Body.String())
	}
	var rep report.Report
	a.attach(&rep)
	if len(rep.Calls) != 1 {
		t.Fatalf("заявок в отчёте: %d", len(rep.Calls))
	}
	c := rep.Calls[0]
	if c.Text != "Не печатает принтер" || c.User != "ДОМИНА\\иван" || c.ShotW != 800 || !assistShotOK(c.Shot) {
		t.Errorf("заявка: text=%q user=%q w=%d shotOK=%v", c.Text, c.User, c.ShotW, assistShotOK(c.Shot))
	}
	if c.Phone != "+375 29 123-45-67" {
		t.Errorf("телефон заявки не нормализован: %q", c.Phone)
	}
	if !strings.Contains(w.Body.String(), `"phone":"+375 29 123-45-67"`) {
		t.Errorf("в ответе нет нормализованного телефона: %s", w.Body.String())
	}
	// сервер принял отчёт — очередь пуста и сохранена
	a.sent()
	a.mu.Lock()
	if len(a.queue) != 0 {
		t.Errorf("очередь не пуста")
	}
	a.mu.Unlock()
	if b, err := os.ReadFile(filepath.Join(dir, "assist.json")); err == nil && strings.Contains(string(b), "Не печатает") {
		t.Errorf("assist.json после доставки: %s", b)
	}
	// повтор по тому же номеру — заявка уже отправлена
	w = assistDo(t, a, "POST", "/call", `{"nonce":"aaaaaaaaaaaaaaaa","text":"ещё раз","phone":"291234567"}`, true)
	if w.Code != 409 {
		t.Errorf("повтор заявки: %d %s", w.Code, w.Body.String())
	}
}

func TestAssistTextAndCooldown(t *testing.T) {
	a := newAssist(t.TempDir())
	// управляющие знаки исчезают, длина ограничена
	body, _ := json.Marshal(map[string]string{"nonce": strings.Repeat("1", 16), "text": strings.Repeat("слово ", 200) + "\r\nвтор\x01ая строка", "phone": "80291234567"})
	w := assistDo(t, a, "POST", "/call", string(body), true)
	if w.Code != 200 {
		t.Fatalf("call: %d %s", w.Code, w.Body.String())
	}
	var rep report.Report
	a.attach(&rep)
	if len(rep.Calls) != 1 {
		t.Fatal("заявка не в очереди")
	}
	c := rep.Calls[0]
	if strings.ContainsRune(c.Text, 1) {
		t.Errorf("текст не очищен: %q", c.Text)
	}
	if len([]rune(c.Text)) > assistTextMax+1 || !strings.HasSuffix(c.Text, "…") {
		t.Errorf("текст не ограничен: %d знаков", len([]rune(c.Text)))
	}
	a.sent() // как будто сервер принял
	// пустой текст не принимается
	w = assistDo(t, a, "POST", "/call", `{"nonce":"2222222222222222","text":"  ","phone":"291234567"}`, true)
	if w.Code != 400 {
		t.Errorf("пустой текст: %d", w.Code)
	}
	// антиспам: вторая заявка подряд — слишком часто
	w = assistDo(t, a, "POST", "/call", `{"nonce":"3333333333333333","text":"второй звонок","phone":"291234567"}`, true)
	if w.Code != 429 {
		t.Errorf("антиспам не сработал: %d %s", w.Code, w.Body.String())
	}
	// после cooldown снова можно, переводы строк сохраняются, \x07 исчезает
	a.mu.Lock()
	a.lastCall = a.now().Add(-assistCooldown - time.Second)
	a.mu.Unlock()
	body2, _ := json.Marshal(map[string]string{"nonce": strings.Repeat("3", 16), "text": "первая\nвторая\x07строка", "phone": "+375 29 123-45-67"})
	w = assistDo(t, a, "POST", "/call", string(body2), true)
	if w.Code != 200 {
		t.Fatalf("после cooldown: %d %s", w.Code, w.Body.String())
	}
	rep = report.Report{}
	a.attach(&rep)
	if len(rep.Calls) != 1 || strings.Count(rep.Calls[0].Text, "\n") != 1 || strings.ContainsRune(rep.Calls[0].Text, 7) {
		t.Errorf("переводы строк: %q", rep.Calls[0].Text)
	}
	// нечисловой/короткий nonce не проходит
	w = assistDo(t, a, "POST", "/call", `{"nonce":"zzzz","text":"х","phone":"291234567"}`, true)
	if w.Code != 400 {
		t.Errorf("плохой nonce: %d", w.Code)
	}
}

func TestAssistStageLimits(t *testing.T) {
	a := newAssist(t.TempDir())
	shot := assistJPEG(t)
	// снимок больше лимита — отказ
	big := shot + strings.Repeat("Q", assistShotMax)
	w := assistDo(t, a, "POST", "/stage", fmt.Sprintf(`{"nonce":"aaaaaaaaaaaaaaaa","shot":"%s"}`, big), true)
	if w.Code != 400 {
		t.Errorf("большой снимок: %d", w.Code)
	}
	// не-JPEG — отказ
	w = assistDo(t, a, "POST", "/stage", `{"nonce":"aaaaaaaaaaaaaaaa","shot":"AAAA"}`, true)
	if w.Code != 400 {
		t.Errorf("не-JPEG: %d", w.Code)
	}
	// больше assistPendingMax снимков — старые вытесняются
	for i := 0; i < assistPendingMax+2; i++ {
		w = assistDo(t, a, "POST", "/stage", fmt.Sprintf(`{"nonce":"%016x","shot":"%s","user":"u%d"}`, i, shot, i), true)
		if w.Code != 200 {
			t.Fatalf("stage %d: %d %s", i, w.Code, w.Body.String())
		}
	}
	a.mu.Lock()
	n := len(a.pending)
	a.mu.Unlock()
	if n != assistPendingMax {
		t.Errorf("в памяти %d снимков, должно быть %d", n, assistPendingMax)
	}
	// устаревший снимок: заявка уходит без него (страницу открыли заранее)
	a.mu.Lock()
	a.lastCall = time.Time{}
	a.now = func() time.Time { return time.Now().Add(assistStageKeep + time.Minute) }
	a.mu.Unlock()
	w = assistDo(t, a, "POST", "/call", `{"nonce":"0000000000000000","text":"без снимка","phone":"291234567","attach":true}`, true)
	if w.Code != 200 {
		t.Fatalf("call по устаревшему снимку: %d %s", w.Code, w.Body.String())
	}
	var rep report.Report
	a.attach(&rep)
	if len(rep.Calls) != 1 || rep.Calls[0].Shot != "" || rep.Calls[0].User != "" {
		t.Errorf("устаревший снимок: %d заявок, shot=%q user=%q", len(rep.Calls), rep.Calls[0].Shot, rep.Calls[0].User)
	}
}

func TestAssistQueueTrim(t *testing.T) {
	a := newAssist(t.TempDir())
	shot := assistJPEG(t)
	for i := 0; i < assistQueueMax+4; i++ {
		a.mu.Lock()
		a.lastCall = time.Time{} // антиспам не мешает насыпать очередь
		a.mu.Unlock()
		w := assistDo(t, a, "POST", "/call", fmt.Sprintf(`{"nonce":"%016x","text":"заявка %d","phone":"291234567"}`, i, i), true)
		if w.Code != 200 {
			t.Fatalf("call %d: %d", i, w.Code)
		}
		a.mu.Lock()
		a.queue[len(a.queue)-1].Shot = shot // снимок добавляем вручную: заявки приходят без него
		a.mu.Unlock()
	}
	a.mu.Lock()
	if len(a.queue) != assistQueueMax {
		a.mu.Unlock()
		t.Fatalf("в очереди %d заявок", len(a.queue))
	}
	total := 0
	for _, c := range a.queue {
		total += len(c.Shot)
	}
	a.mu.Unlock()
	if total > assistQueueBytes {
		t.Errorf("снимков в очереди %d байт", total)
	}
	// переполнение по байтам: снимок выбрасывается, текст остаётся
	a.mu.Lock()
	a.queue[assistQueueMax-1].Shot = strings.Repeat("A", assistQueueBytes+100)
	wantText := a.queue[assistQueueMax-1].Text
	a.trimQueueLocked()
	shotKept, textKept := a.queue[assistQueueMax-1].Shot, a.queue[assistQueueMax-1].Text
	a.mu.Unlock()
	if shotKept != "" || textKept != wantText {
		t.Errorf("переполнение по байтам: shot=%d text=%q (хотели %q)", len(shotKept), textKept, wantText)
	}
}

func TestAssistServeHTTP(t *testing.T) {
	a := newAssist(t.TempDir())
	// страница и её CSP
	w := assistDo(t, a, "GET", "/", "", false)
	if w.Code != 200 || !bytes.Contains(w.Body.Bytes(), []byte("Позвать администратора")) {
		t.Fatalf("страница: %d", w.Code)
	}
	// поле телефона обязательное (1.0.65)
	if !bytes.Contains(w.Body.Bytes(), []byte(`id="phone"`)) {
		t.Error("на странице заявки нет поля телефона")
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("CSP: %q", csp)
	}
	// пинг отвечает телом Zentrix CSL assist
	w = assistDo(t, a, "GET", "/ping", "", false)
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), assistPingBody) {
		t.Errorf("ping: %d %q", w.Code, w.Body.String())
	}
	// неверный Host — отказ
	req := httptest.NewRequest("GET", "http://evil.example:0/ping", nil)
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Errorf("чужой Host: %d", rec.Code)
	}
	// неизвестный путь — 404
	w = assistDo(t, a, "GET", "/other", "", false)
	if w.Code != 404 {
		t.Errorf("404: %d", w.Code)
	}
}

func TestAssistLoopBind(t *testing.T) {
	a := newAssist(t.TempDir())
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { a.Loop(stop); close(done) }()
	defer func() { close(stop); <-done }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		a.mu.Lock()
		port := a.port
		a.mu.Unlock()
		if port != 0 || time.Now().After(deadline) {
			if port == 0 {
				t.Skip("порты 12787…12796 заняты другим приложением")
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	a.mu.Lock()
	port := a.port
	a.mu.Unlock()
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/ping", port))
	if err != nil {
		t.Fatalf("ping через слушатель: %v", err)
	}
	b := make([]byte, 64)
	n, _ := resp.Body.Read(b)
	resp.Body.Close()
	if !strings.HasPrefix(string(b[:n]), assistPingBody) {
		t.Errorf("ping: %q", string(b[:n]))
	}
}

func TestAssistRunAssistNoService(t *testing.T) {
	// без службы на 127.0.0.1 запускач объясняет, что делать
	var boxed string
	err := RunAssist(nil, func(title, text string) { boxed = text })
	if err == nil {
		t.Skip("на 127.0.0.1 кто-то отвечает как служба Zentrix CSL")
	}
	if !strings.Contains(err.Error(), "Служба Zentrix CSL не отвечает") {
		t.Errorf("ошибка без службы: %v", err)
	}
	if boxed != "" && !strings.Contains(boxed, "Служба Zentrix CSL не отвечает") {
		t.Errorf("MessageBox: %q", boxed)
	}
}

func TestAssistSanitize(t *testing.T) {
	if s := sanitizeCallText(" 和控制\t\v\x1b  много   пробелов "); strings.ContainsAny(s, "\v\x1b\t") || strings.Contains(s, "  ") {
		t.Errorf("sanitizeCallText: %q", s)
	}
	// текст заявки: переводы строк сохраняются, длина ограничена
	s := sanitizeCallMessage("первая\r\nвторая\r\n\x07третья")
	if strings.Count(s, "\n") != 2 || strings.ContainsRune(s, 7) {
		t.Errorf("sanitizeCallMessage: %q", s)
	}
	if got := sanitizeCallMessage(strings.Repeat("слово ", 200)); len([]rune(got)) > assistTextMax+1 || !strings.HasSuffix(got, "…") {
		t.Errorf("текст не ограничен: %d знаков", len([]rune(got)))
	}
}

func TestAssistShotOK(t *testing.T) {
	if !assistShotOK(assistJPEG(t)) {
		t.Error("правильный JPEG не принят")
	}
	if assistShotOK("AAAA") || assistShotOK("!") || assistShotOK("") {
		t.Error("мусор принят как JPEG")
	}
}

// Телефон в заявке обязателен (1.0.65): без телефона / с нераспознанным — отказ,
// страница получает понятную ошибку; распознанные форматы нормализуются.
func TestAssistCallPhone(t *testing.T) {
	a := newAssist(t.TempDir())
	post := func(body string) *httptest.ResponseRecorder {
		return assistDo(t, a, "POST", "/call", body, true)
	}
	// без телефона — отказ
	w := post(`{"nonce":"1111111111111111","text":"заявка без телефона"}`)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "Укажите телефон") {
		t.Errorf("без телефона: %d %s", w.Code, w.Body.String())
	}
	// нераспознанный телефон — отказ
	w = post(`{"nonce":"1111111111111111","text":"заявка","phone":"12345"}`)
	if w.Code != 400 {
		t.Errorf("плохой телефон: %d %s", w.Code, w.Body.String())
	}
	// ошибкой заявка не считается: cooldown не запущен, очередь пуста
	a.mu.Lock()
	if len(a.queue) != 0 || !a.lastCall.IsZero() {
		t.Errorf("отказ занял очередь или cooldown: %d %v", len(a.queue), a.lastCall)
	}
	a.mu.Unlock()
	// местный номер → международный формат
	w = post(`{"nonce":"1111111111111111","text":"принтер висит","phone":"291234567"}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "+375 29 123-45-67") {
		t.Errorf("местный номер: %d %s", w.Code, w.Body.String())
	}
	a.sent()
	a.mu.Lock()
	a.lastCall = time.Time{} // антиспам не мешает следующей проверке
	a.mu.Unlock()
	// межгород 80… и полный +375…
	for _, tc := range []struct{ body, want string }{
		{`{"nonce":"2222222222222222","text":"два","phone":"80291234567"}`, "+375 29 123-45-67"},
		{`{"nonce":"3333333333333333","text":"три","phone":"+375 44 777-88-99"}`, "+375 44 777-88-99"},
	} {
		a.mu.Lock()
		a.lastCall = time.Time{}
		a.mu.Unlock()
		w = post(tc.body)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", tc.body, w.Code, w.Body.String())
		}
		var rep report.Report
		a.attach(&rep)
		if len(rep.Calls) != 1 || rep.Calls[0].Phone != tc.want {
			t.Errorf("phone=%q, want %q", rep.Calls[len(rep.Calls)-1].Phone, tc.want)
		}
		a.sent()
	}
}
