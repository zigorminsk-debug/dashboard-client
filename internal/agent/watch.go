package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// The agent as a watcher of the Zentrix CSL server: when the server stops
// accepting reports, Zentrix CSL cannot alert anybody — so the agent writes
// to Telegram itself (settings come from the server, see report.Watch).

var telegramAPI = "https://api.telegram.org"

func watchPath() string { return filepath.Join(Dir(), "watch.json") }

// watcher keeps the watcher settings and the state of the current outage.
type watcher struct {
	mu       sync.Mutex
	cfg      *report.Watch
	notified bool      // a "server is down" message was sent
	since    time.Time // first failed report of the current outage
	sent     time.Time
	lastErr  string
	busy     bool
	send     func(token, chat, text string) error
}

func newWatcher() *watcher {
	w := &watcher{send: sendTelegram}
	if b, err := os.ReadFile(watchPath()); err == nil {
		var c report.Watch
		if json.Unmarshal(b, &c) == nil && c.Token != "" {
			w.cfg = &c
		}
	}
	return w
}

// apply stores the settings from the server (nil = not a watcher).
func (w *watcher) apply(c *report.Watch) {
	w.mu.Lock()
	defer w.mu.Unlock()
	old, _ := json.Marshal(w.cfg)
	nw, _ := json.Marshal(c)
	if bytes.Equal(old, nw) {
		return
	}
	if c == nil || c.Token == "" {
		w.cfg = nil
		os.Remove(watchPath())
		log.Printf("Агент больше не сторожит сервер Zentrix CSL")
		return
	}
	w.cfg = c
	os.MkdirAll(Dir(), 0700)
	if err := os.WriteFile(watchPath(), nw, 0600); err != nil {
		log.Printf("watch: %v", err)
	}
	log.Printf("Агент сторожит сервер Zentrix CSL: сообщит в Telegram, если сервер не отвечает %d мин", c.AfterMin)
}

// serverDown reports whether a send error means that the server is not
// reachable (a rejected key is not an outage).
func serverDown(err error) bool {
	return err != nil && !strings.Contains(err.Error(), "сервер ответил 4")
}

// failed is called after every failed report.
func (w *watcher) failed(err error, agentName, client string, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !serverDown(err) {
		return
	}
	if w.since.IsZero() {
		w.since = now
	}
	c := w.cfg
	if c == nil || w.notified || w.busy {
		return
	}
	after := time.Duration(c.AfterMin) * time.Minute
	if after < 3*time.Minute {
		after = 10 * time.Minute
	}
	if c.Role > 0 {
		after += 5 * time.Minute // backup watcher
	}
	if now.Sub(w.since) < after {
		return
	}
	server := c.Server
	if server == "" {
		server = "Zentrix CSL"
	}
	who := "«" + agentName + "»"
	if client != "" {
		who += " (клиент " + client + ")"
	}
	text := fmt.Sprintf("⚠️ <b>Zentrix CSL не принимает данные</b>\nСервер «%s» не отвечает уже %s — <b>тревоги о сбоях клиентов сейчас не приходят</b>.\n"+
		"Сообщает агент %s. Ошибка: %s\nПроверьте компьютер с Zentrix CSL: включён ли он, есть ли интернет, запущена ли программа.\n"+
		"<i>Если такое сообщение пришло только от одного агента, возможно, проблема со связью у этого клиента.</i>",
		html.EscapeString(server), durText(now.Sub(w.since)), html.EscapeString(who), html.EscapeString(trimErr(err.Error())))
	w.busy = true
	go w.deliver(c, text, true)
}

// ok is called after every delivered report.
func (w *watcher) ok(agentName string, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	since, notified := w.since, w.notified
	w.since, w.notified = time.Time{}, false
	if !notified || w.cfg == nil {
		return
	}
	text := fmt.Sprintf("✅ <b>Сервер Zentrix CSL снова принимает данные</b>\nСвязь агента «%s» с сервером восстановлена, перерыв: %s.",
		html.EscapeString(agentName), durText(now.Sub(since)))
	go w.deliver(w.cfg, text, false)
}

func (w *watcher) deliver(c *report.Watch, text string, down bool) {
	var errs []string
	okN := 0
	for _, chat := range c.Chats {
		if err := w.send(c.Token, chat, text); err != nil {
			errs = append(errs, err.Error())
		} else {
			okN++
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.busy = false
	if okN > 0 {
		w.sent, w.lastErr = time.Now().UTC(), ""
		if down {
			w.notified = true
		}
		log.Printf("Сообщение о сервере Zentrix CSL отправлено в Telegram")
		return
	}
	w.lastErr = strings.Join(errs, "; ")
	log.Printf("Не удалось отправить сообщение о сервере Zentrix CSL в Telegram: %s", w.lastErr)
}

// attach adds the watcher state to a report.
func (w *watcher) attach(r *report.Report) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r.WatchCapable = true
	r.Watching = w.cfg != nil
	r.WatchSent, r.WatchErr = w.sent, w.lastErr
}

func sendTelegram(token, chat, text string) error {
	body, _ := json.Marshal(map[string]interface{}{"chat_id": chat, "text": text, "parse_mode": "HTML", "disable_web_page_preview": true})
	cl := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
	resp, err := cl.Post(telegramAPI+"/bot"+token+"/sendMessage", "application/json", bytes.NewReader(body))
	if err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), token, "***"))
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r) // audit: bounded answer
	if !r.OK {
		return fmt.Errorf("Telegram: HTTP %d %s", resp.StatusCode, r.Description)
	}
	return nil
}

func durText(d time.Duration) string {
	m := int(d.Minutes())
	if m < 60 {
		return fmt.Sprintf("%d мин", m)
	}
	return fmt.Sprintf("%d ч %d мин", m/60, m%60)
}

func trimErr(s string) string {
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "…"
	}
	return s
}
