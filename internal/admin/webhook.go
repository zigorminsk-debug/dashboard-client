package admin

// Исходящие webhooks на тревоги (1.0.262, приоритет C из плана «Делай всё
// по плану»). На каждую тревогу и каждое восстановление панель POST-ит
// JSON на заданные URL (Настройки → «Уведомления и звук» → «Webhook URL»):
// своё ПО, менеджер инцидентов, мессенджер-мост — что угодно. Отправка
// асинхронная и не влияет на обработку тревоги; при нескольких URL каждый
// получает событие независимо. Если задан секрет — тело подписывается
// HMAC-SHA256 (заголовок X-Zentrix-Signature: sha256=<hex>), приёмник может
// проверить подлинность (docs: тот же секрет).

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// WebhookEvent — тело POST-запроса.
type WebhookEvent struct {
	Event    string    `json:"event"`          // raise, resolve, test
	Time     time.Time `json:"time"`           // момент отправки
	Severity string    `json:"severity"`       // critical, warning (raise/resolve)
	Title    string    `json:"title,omitempty"`
	Message  string    `json:"message,omitempty"`
	Client   string    `json:"client,omitempty"`
	ClientID string    `json:"clientId,omitempty"`
	AgentID  string    `json:"agentId,omitempty"`
	Since    time.Time `json:"since,omitempty"` // когда тревога поднялась
	Duration string    `json:"duration,omitempty"` // «2 ч 5 мин» — для resolve
}

// webhookURLs: один или несколько адресов — запятая, точка с запятой или
// перенос строки (последний URL пишут с новой строки).
func webhookURLs(s string) []string {
	var out []string
	for _, u := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' }) {
		if u = strings.TrimSpace(u); u != "" {
			out = append(out, u)
		}
	}
	return out
}

// webhookSendLocked: собрать событие тревоги под замком (имя клиента) и
// отправить в фоне — notifyLocked держит a.mu, сеть в нём ждать нельзя.
func (a *App) webhookSendLocked(al *Alert, recovered bool) {
	if strings.TrimSpace(a.data.Settings.WebhookURL) == "" {
		return
	}
	ev := WebhookEvent{
		Event:    "raise",
		Time:     time.Now(),
		Severity: al.Severity,
		Title:    al.Title,
		Message:  al.Message,
		ClientID: al.ClientID,
		AgentID:  al.AgentID,
		Since:    al.Since,
	}
	if recovered {
		ev.Event = "resolve"
		ev.Duration = humanDuration(time.Since(al.Since))
	}
	if c := a.findClient(al.ClientID); c != nil {
		ev.Client = c.Name
	}
	go a.sendWebhookEvent(ev)
}

// sendWebhookEvent: POST на каждый URL. Ошибка адреса не задерживает другие.
// Неудачи — в журнал (одна строка на URL) и в серверный лог.
func (a *App) sendWebhookEvent(ev WebhookEvent) {
	urls := webhookURLs(a.Settings().WebhookURL)
	if len(urls) == 0 {
		return
	}
	body, err := json.Marshal(ev)
	if err != nil {
		log.Printf("webhook: %v", err)
		return
	}
	secret := a.Settings().WebhookSecret
	var sig string
	if secret != "" {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(body)
		sig = "sha256=" + hex.EncodeToString(m.Sum(nil))
	}
	for _, u := range urls {
		if err := webhookPost(u, body, sig); err != nil {
			log.Printf("webhook %s: %v", u, err)
			a.mu.Lock()
			a.logLocked("err", ev.ClientID, "Webhook не доставлен: "+u, err.Error())
			a.mu.Unlock()
			continue
		}
		a.mu.Lock()
		a.logLocked("ok", ev.ClientID, "Webhook: "+ev.Event+" → "+u, ev.Title)
		a.mu.Unlock()
	}
}

// webhookPost — один POST с таймаутом 10 с; подпись — если секрет задан.
func webhookPost(url string, body []byte, sig string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "ZentrixCSL-Webhook")
	if sig != "" {
		req.Header.Set("X-Zentrix-Signature", sig)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("код %d", resp.StatusCode)
	}
	return nil
}

// apiWebhookTest: POST /api/test/webhook — кнопка «Проверить webhook» в
// настройках. Отправляет тестовое событие на все URL и отдаёт результат
// по каждому (адрес → ок/ошибка) — видно, какой приёмник не отвечает.
func (a *App) apiWebhookTest(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	urls := webhookURLs(a.data.Settings.WebhookURL)
	secret := a.data.Settings.WebhookSecret
	a.mu.RUnlock()
	if len(urls) == 0 {
		writeErr(w, 400, "укажите Webhook URL в настройках и сохраните")
		return
	}
	body, _ := json.Marshal(WebhookEvent{
		Event:    "test",
		Time:     time.Now(),
		Severity: "warning",
		Title:    "Проверка webhook Zentrix CSL",
		Message:  "Если вы видите это событие — приёмник настроен верно.",
	})
	var sig string
	if secret != "" {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write(body)
		sig = "sha256=" + hex.EncodeToString(m.Sum(nil))
	}
	type res struct {
		URL string `json:"url"`
		OK  bool   `json:"ok"`
		Err string `json:"err,omitempty"`
	}
	out := []res{}
	for _, u := range urls {
		if err := webhookPost(u, body, sig); err != nil {
			out = append(out, res{URL: u, Err: err.Error()})
			continue
		}
		out = append(out, res{URL: u, OK: true})
	}
	writeJSON(w, map[string]interface{}{"ok": true, "results": out})
}
