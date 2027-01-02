package admin

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// minuteLoop runs periodic housekeeping: daily Telegram summary, database
// backups, saving the history store.
func (a *App) minuteLoop() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	lastHistSave := time.Now()
	lastPrune := time.Time{}
	lastTick := time.Now()
	for {
		select {
		case <-a.quit:
			return
		case now := <-t.C:
			a.aliveTick(lastTick, now)
			a.saveNetLogs() // received Syslog: at most one write a minute
			lastTick = now
			a.dailyCheck(now)
			a.dataBackupCheck(now)
			a.extPortsCheck(now) // внешние порты клиентов: раз в час по одному
			a.mailCheck(now)     // почта клиентов (SPF/DMARC/DNSBL): раз в час по одному
			if now.Sub(lastHistSave) >= 10*time.Minute {
				if err := a.history.Save(a.historyPath()); err != nil {
					log.Printf("history: %v", err)
				}
				lastHistSave = now
			}
			if now.Sub(lastPrune) >= 24*time.Hour {
				a.history.Prune(120 * 24 * time.Hour)
				lastPrune = now
			}
		}
	}
}

// heartbeatLoop pings the external monitoring URL (healthchecks.io, Uptime
// Kuma push, etc.): if this computer or Zentrix CSL stops working, the
// external service notices the missing pings and notifies the administrator.
func (a *App) heartbeatLoop() {
	cl := &http.Client{Timeout: 15 * time.Second}
	for {
		s := a.Settings()
		wait := time.Duration(s.HeartbeatSec) * time.Second
		if wait < 15*time.Second {
			wait = 60 * time.Second
		}
		select {
		case <-a.quit:
			return
		case <-time.After(wait):
		}
		s = a.Settings()
		u := strings.TrimSpace(s.HeartbeatURL)
		if u == "" {
			continue
		}
		a.mu.RLock()
		alive := time.Since(a.lastTick) < 2*time.Minute
		a.mu.RUnlock()
		if !alive {
			// monitoring is frozen: do not report "healthy"
			log.Printf("watchdog: цикл мониторинга не отвечает, heartbeat не отправлен")
			a.mu.Lock()
			a.heartbeat.Error = "цикл мониторинга завис — heartbeat не отправляется"
			a.mu.Unlock()
			continue
		}
		err := sendHeartbeat(cl, u)
		a.mu.Lock()
		if err != nil {
			a.heartbeat.Error = err.Error()
		} else {
			a.heartbeat.Last, a.heartbeat.Error = time.Now(), ""
		}
		a.mu.Unlock()
	}
}

func sendHeartbeat(cl *http.Client, u string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Zentrix CSL")
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("%s", shortNetErr(err))
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
