package admin

// Исходящие webhooks на тревоги (webhook.go, 1.0.262): разбивка списка
// адресов, подпись HMAC-SHA256, доставка и тест-кнопка.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebhookURLs(t *testing.T) {
	got := webhookURLs(" https://a.example/hook , https://b.example/hook\nhttps://c.example/hook;  ")
	if len(got) != 3 || got[0] != "https://a.example/hook" || got[2] != "https://c.example/hook" {
		t.Fatalf("%q", got)
	}
	if got := webhookURLs(""); got != nil {
		t.Fatalf("пустой: %q", got)
	}
}

func TestWebhookSendAndSign(t *testing.T) {
	a := newTestApp(t)
	var sig, ev string
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ev = string(b)
		sig = r.Header.Get("X-Zentrix-Signature")
		close(done)
	}))
	defer srv.Close()

	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Ромашка"})
	a.mu.Lock()
	a.data.Settings.WebhookURL = srv.URL
	a.data.Settings.WebhookSecret = "секрет123"
	al := &Alert{Key: "agent:ag1:disk:C:", ID: "al1", ClientID: "c1", AgentID: "ag1",
		Severity: "critical", Title: "тревога", Message: "мало места", Since: time.Now().Add(-time.Hour)}
	a.webhookSendLocked(al, false)
	a.mu.Unlock()

	<-done
	if !strings.Contains(ev, `"event":"raise"`) || !strings.Contains(ev, `"client":"Ромашка"`) {
		t.Fatalf("тело: %s", ev)
	}
	if !strings.HasPrefix(sig, "sha256=") {
		t.Fatalf("подписи нет: %q", sig)
	}
	m := hmac.New(sha256.New, []byte("секрет123"))
	m.Write([]byte(ev))
	if sig != "sha256="+hex.EncodeToString(m.Sum(nil)) {
		t.Fatalf("подпись не сходится: %q", sig)
	}

	// resolve содержит длительность
	done = make(chan struct{})
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ev = string(b)
		close(done)
	}))
	defer srv2.Close()
	a.mu.Lock()
	a.data.Settings.WebhookURL = srv2.URL
	a.webhookSendLocked(al, true)
	a.mu.Unlock()
	<-done
	if !strings.Contains(ev, `"event":"resolve"`) || !strings.Contains(ev, `"duration"`) {
		t.Fatalf("resolve: %s", ev)
	}
}

func TestWebhookTestAPI(t *testing.T) {
	a := newTestApp(t)
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		if json.Unmarshal(b, &m) == nil && m["event"] == "test" {
			hit = true
		}
	}))
	defer srv.Close()

	// без адреса — ошибка
	w := httptest.NewRecorder()
	a.apiWebhookTest(w, httptest.NewRequest("POST", "/api/test/webhook", nil))
	if w.Code != 400 {
		t.Fatalf("без адреса: %d", w.Code)
	}

	a.mu.Lock()
	a.data.Settings.WebhookURL = srv.URL
	a.mu.Unlock()
	w = httptest.NewRecorder()
	a.apiWebhookTest(w, httptest.NewRequest("POST", "/api/test/webhook", nil))
	if w.Code != 200 {
		t.Fatalf("test: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"ok":true`) || !strings.Contains(w.Body.String(), srv.URL) {
		t.Fatalf("ответ: %s", w.Body.String())
	}
	if !hit {
		t.Fatalf("приёмник не получил тестовое событие")
	}
}
