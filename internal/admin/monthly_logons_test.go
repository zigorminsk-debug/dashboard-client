package admin

// «Входы и перезагрузки» в ежемесячном отчёте (1.0.177): за окно отчёта
// попадают входы (console/rdp) и события питания (reboot/off/emergency),
// новейшие сверху, не более 60 строк — всего в LoginsTotal.

import (
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestMonthlyLogins(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.data.Clients = []*Client{{ID: "c1", Name: "Альфа"}}
	from := now.Add(-2 * time.Hour)
	mkAt := func(at time.Time, kind, user string) report.LogonEvent {
		return report.LogonEvent{Key: at.UTC().Format(time.RFC3339) + "|" + user + "|" + kind + "|", T: at.UTC(), User: user, Kind: kind}
	}
	rdp := mkAt(from.Add(10*time.Minute), "rdp", "ALFA\\buh")
	rdp.IP = "192.168.1.55"
	reboot := mkAt(from.Add(30*time.Minute), "reboot", "система")
	reboot.Text = "процесс: shutdown.exe"
	emg := mkAt(from.Add(50*time.Minute), "emergency", "")
	emg.Text = "Система перезагрузилась, завершив работу с ошибкой"
	early := mkAt(from.Add(-time.Hour), "off", "система") // до окна — не попадает
	a.agents = map[string]*AgentRec{
		"a1": {ID: "a1", Hostname: "SRV", ClientID: "c1", LastSeen: now,
			Logons: []report.LogonEvent{rdp, reboot, emg, early},
			Report: &report.Report{Hostname: "SRV"}},
	}
	a.mu.Lock()
	rc := a.buildClientReportLocked(a.data.Clients[0], from, now)
	a.mu.Unlock()
	if len(rc.Logins) != 3 || rc.LoginsTotal != 3 {
		t.Fatalf("записей в отчёте: %d/%d, надо 3/3", len(rc.Logins), rc.LoginsTotal)
	}
	if rc.Logins[0].What != "⚡ аварийное выключение" || rc.Logins[0].Who != "" {
		t.Errorf("новейшая запись: %+v", rc.Logins[0])
	}
	if rc.Logins[1].Note != "процесс: shutdown.exe" || rc.Logins[1].Who != "система" {
		t.Errorf("перезагрузка: %+v", rc.Logins[1])
	}
	if rc.Logins[2].What != "🖥 вход по RDP" || rc.Logins[2].Note != "с 192.168.1.55" {
		t.Errorf("RDP: %+v", rc.Logins[2])
	}
	// лимит 60 строк: 62 перезагрузки поверх трёх событий — 60 из 65
	for i := 0; i < 62; i++ {
		a.agents["a1"].Logons = append(a.agents["a1"].Logons, mkAt(now.Add(-time.Duration(i+1)*time.Minute), "reboot", "система"))
	}
	a.mu.Lock()
	rc = a.buildClientReportLocked(a.data.Clients[0], from, now)
	a.mu.Unlock()
	if len(rc.Logins) != 60 || rc.LoginsTotal != 65 {
		t.Fatalf("лимит: %d/%d, надо 60/65", len(rc.Logins), rc.LoginsTotal)
	}
}
