package admin

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestNeedTotpAfterUpdate — обновление без ключа требует настройку; первый
// запуск, та же версия и уже заданный ключ — нет.
func TestNeedTotpAfterUpdate(t *testing.T) {
	if !needTotpAfterUpdate("1.0.148", "1.0.149", "") {
		t.Fatal("обновление без ключа должно требовать настройку")
	}
	for _, c := range []struct {
		old, upd, secret string
		want             bool
	}{
		{"", "1.0.149", "", false},              // первый запуск
		{"1.0.149", "1.0.149", "", false},       // версия не менялась
		{"1.0.148", "1.0.149", "SECRET", false}, // ключ уже задан
	} {
		if got := needTotpAfterUpdate(c.old, c.upd, c.secret); got != c.want {
			t.Errorf("needTotpAfterUpdate(%q, %q, %q) = %v, ждали %v",
				c.old, c.upd, c.secret, got, c.want)
		}
	}
}

// TestTotpForceFlow — флаг обновления блокирует панель (state totpForce),
// включение ключа снимает блокировку.
func TestTotpForceFlow(t *testing.T) {
	a := newTestApp(t)
	a.data.Settings.NeedTotp = true
	st := a.stateJSONFor(false).(map[string]interface{})
	if st["totpForce"] != true {
		t.Fatalf("totpForce = %v, ждали true", st["totpForce"])
	}
	w := totpCall(t, a, `{"action":"new"}`)
	if w.Code != 200 {
		t.Fatalf("new: %d %s", w.Code, w.Body.String())
	}
	var ns struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ns); err != nil || ns.Secret == "" {
		t.Fatalf("секрет: %v %q", err, ns.Secret)
	}
	w = totpCall(t, a, `{"action":"enable","code":"`+totpCode(ns.Secret, time.Now())+`"}`)
	if w.Code != 200 {
		t.Fatalf("enable: %d %s", w.Code, w.Body.String())
	}
	if a.data.Settings.NeedTotp {
		t.Fatal("NeedTotp не снят включением ключа")
	}
	st = a.stateJSONFor(false).(map[string]interface{})
	if st["totpForce"] != false {
		t.Fatalf("totpForce = %v, ждали false", st["totpForce"])
	}
}

// RFC 6238, шаг59: секрет "12345678901234567890" (base32) → код94287082,
// наш формат — последние6 цифр.
func TestTotpCodeRFC(t *testing.T) {
	sec := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if c := totpCode(sec, time.Unix(59, 0)); c != "287082" {
		t.Fatalf("код: %q, ожидалось287082", c)
	}
	if !totpVerify(sec, "287082", time.Unix(59, 0)) {
		t.Fatal("верный код не принят")
	}
	if totpVerify(sec, "000000", time.Unix(59, 0)) {
		t.Fatal("ложное совпадение")
	}
	if totpVerify(sec, "28708", time.Unix(59, 0)) || totpVerify(sec, "2870821", time.Unix(59, 0)) {
		t.Fatal("принят код неверной длины")
	}
	// соседний шаг (окно ±1) — поправка времени на телефоне
	if !totpVerify(sec, totpCode(sec, time.Unix(59+30, 0)), time.Unix(59, 0)) {
		t.Fatal("соседний шаг не принят")
	}
}


// Операции, меняющие клиентов, привязки и настройки безопасности, требуют
// TOTP при включённой защите; чтение и обычная диагностика остаются доступны.
func TestTotpPathSensitiveRoutes(t *testing.T) {
	for _, c := range []struct {
		path string
		want bool
	}{
		{"clients", true},
		{"router/r1/resetkey", true},
		{"agents/a1/assign", true},
		{"hosts/h1/agent", true},
		{"security/filters", true},
		{"security/filters/f1", true},
		{"agents/a1/seclog-days", true},
		{"agents/a1/command", true},
		{"agents/a1/hw-poll", false},
		{"alerts/ack", false},
		{"state", false},
	} {
		if got := totpPath(c.path); got != c.want {
			t.Errorf("totpPath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func totpCall(t *testing.T, a *App, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/security/totp", bytes.NewBufferString(body))
	r.Header.Set("X-ZentrixCSL", "1")
	a.apiRouter(w, r)
	return w
}

// Полный цикл: включение → опасный запрос закрыт → разблокировка кодом →
// проходит; неверные коды → пауза.
func TestTotpGateFlow(t *testing.T) {
	a := newTestApp(t)
	// секрета нет — опасный путь открыт (защита не включена)
	w := totpCall(t, a, `{"action":"new"}`)
	if w.Code != 200 {
		t.Fatalf("new: %d %s", w.Code, w.Body.String())
	}
	var ns struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ns); err != nil || len(ns.Secret) < 16 {
		t.Fatalf("секрет: %v %q", err, ns.Secret)
	}
	// включение — верным кодом подготовленного ключа
	if w = totpCall(t, a, `{"action":"enable","code":"`+totpCode(ns.Secret, time.Now())+`"}`); w.Code != 200 {
		t.Fatalf("enable: %d %s", w.Code, w.Body.String())
	}
	// enable выдаёт15-минутную разблокировку — снимаем, как если бы время прошло
	a.mu.Lock()
	a.totpUntil = time.Time{}
	a.mu.Unlock()
	// опасный путь закрыт
	pause := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/clients/c1/pause", bytes.NewBufferString(`{"minutes":60}`))
		r.Header.Set("X-ZentrixCSL", "1")
		a.apiRouter(w, r)
		return w
	}
	w = pause()
	if w.Code != 401 || !strings.Contains(w.Body.String(), `"totp":true`) {
		t.Fatalf("ожидался401 totp: %d %s", w.Code, w.Body.String())
	}
	// неверный код — отказ,5 подряд — пауза (даже верный не проходит)
	for i := 0; i < totpMaxFails; i++ {
		if w = totpCall(t, a, `{"code":"000000"}`); w.Code == 200 {
			t.Fatalf("неверный код принят на попытке %d", i+1)
		}
	}
	if w = totpCall(t, a, `{"code":"`+totpCode(a.data.Settings.TotpSecret, time.Now())+`"}`); w.Code == 200 {
		t.Fatal("верный код принят во время паузы")
	}
	// после паузы разблокировка верным кодом открывает опасные функции
	a.mu.Lock()
	a.totpLock = time.Now().Add(-time.Second)
	a.mu.Unlock()
	if w = totpCall(t, a, `{"code":"`+totpCode(a.data.Settings.TotpSecret, time.Now())+`"}`); w.Code != 200 {
		t.Fatalf("unlock: %d %s", w.Code, w.Body.String())
	}
	if w = pause(); w.Code == 401 {
		t.Fatalf("после разблокировки путь закрыт: %s", w.Body.String())
	}
	// GET — статус без секрета
	w = httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/security/totp", nil)
	a.apiRouter(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Fatalf("status: %d %s", w.Code, w.Body.String())
	}
	// выключение — верным кодом
	if w = totpCall(t, a, `{"action":"disable","code":"`+totpCode(a.data.Settings.TotpSecret, time.Now())+`"}`); w.Code != 200 {
		t.Fatalf("disable: %d %s", w.Code, w.Body.String())
	}
	if a.data.Settings.TotpSecret != "" {
		t.Fatal("секрет не очищен")
	}
	if w = pause(); w.Code == 401 {
		t.Fatal("после выключения путь закрыт")
	}
}

// Смена ключа при включённой защите требует текущий код — чужой доступ к
// API не подменит Google Authenticator своим.
func TestTotpEnableNeedsCurrentCode(t *testing.T) {
	a := newTestApp(t)
	w := totpCall(t, a, `{"action":"new"}`)
	var ns struct {
		Secret string `json:"secret"`
	}
	json.Unmarshal(w.Body.Bytes(), &ns)
	if w = totpCall(t, a, `{"action":"enable","code":"`+totpCode(ns.Secret, time.Now())+`"}`); w.Code != 200 {
		t.Fatalf("enable: %d %s", w.Code, w.Body.String())
	}
	// попытка сменить ключ без текущего кода
	w = totpCall(t, a, `{"action":"new"}`)
	if w.Code == 200 {
		t.Fatal("смена ключа без кода разрешена")
	}
	// с текущим кодом — можно подготовить новый
	cur := totpCode(a.data.Settings.TotpSecret, time.Now())
	if w = totpCall(t, a, `{"action":"new","code":"`+cur+`"}`); w.Code != 200 {
		t.Fatalf("new с текущим кодом: %d %s", w.Code, w.Body.String())
	}
}

// Тревога по трафику без реакции30 минут становится критической; чужие
// предупреждения и взятые в работу не трогаем.
func TestTrafficEscalation(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "agent:ag1:anomaly:net", ClientID: "c1", Severity: "warning",
		Title: "Альфа / SRV1: необычная сетевая активность", Message: "40 Мбит/с наружу"})
	a.raiseLocked(alertSpec{Key: "agent:ag1:disk", ClientID: "c1", Severity: "warning",
		Title: "Диск C: заполнен", Message: "92%"})
	var traffic, other *Alert
	for _, al := range a.alerts {
		if strings.Contains(al.Key, "anomaly:net") {
			traffic = al
		}
		if strings.Contains(al.Key, "disk") {
			other = al
		}
	}
	if traffic == nil || other == nil {
		a.mu.Unlock()
		t.Fatal("тревоги не поднялись")
	}
	// свежая тревога — не трогаем
	a.trafficEscalateLocked(time.Now())
	if traffic.Severity != "warning" {
		a.mu.Unlock()
		t.Fatal("свежая тревога повышена преждевременно")
	}
	//30 минут без реакции → critical; предупреждение по диску не тронуто
	traffic.Since = time.Now().Add(-31 * time.Minute)
	a.trafficEscalateLocked(time.Now())
	if traffic.Severity != "critical" {
		a.mu.Unlock()
		t.Fatalf("severity: %s", traffic.Severity)
	}
	if other.Severity != "warning" {
		a.mu.Unlock()
		t.Fatal("чужое предупреждение повышено")
	}
	// взятая в работу — не повышаем
	a.raiseLocked(alertSpec{Key: "agent:ag2:anomaly:net", ClientID: "c2", Severity: "warning",
		Title: "Бета: сетевая активность", Message: "40 Мбит/с"})
	for _, al := range a.alerts {
		if al.Key == "agent:ag2:anomaly:net" && al.Active {
			al.Since = time.Now().Add(-40 * time.Minute)
			al.TakenBy = "admin"
		}
	}
	a.trafficEscalateLocked(time.Now())
	for _, al := range a.alerts {
		if al.Key == "agent:ag2:anomaly:net" && al.Active && al.Severity != "warning" {
			a.mu.Unlock()
			t.Fatal("взятая в работу тревога повышена")
		}
	}
	a.mu.Unlock()
}
