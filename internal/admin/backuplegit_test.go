package admin

import (
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// «Подтвердить» на тревоге копии (1.0.264): сработка легитимна для ВСЕХ
// клиентов — источник заносится в LegitBackups, тревоги этого источника у
// всех агентов закрываются, вердикт дальше «подтверждено» (тревоги нет).
// «Подтвердить все» (id == "") источники не легитимирует.
func TestBackupLegitByAck(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.raiseLocked(alertSpec{Key: "agent:a1:backup:Vinchin: SRV-1C", AgentID: "a1", Severity: "critical", Title: "x"})
	a.raiseLocked(alertSpec{Key: "agent:a2:backup:Vinchin: SRV-1C", AgentID: "a2", Severity: "warning", Title: "y"})
	a.raiseLocked(alertSpec{Key: "agent:a1:backup:Veeam", AgentID: "a1", Severity: "warning", Title: "z"})
	a.raiseLocked(alertSpec{Key: "agent:a1:disk:C", AgentID: "a1", Severity: "warning", Title: "d"})
	id := ""
	for _, al := range a.alerts {
		if al.Key == "agent:a1:backup:Vinchin: SRV-1C" {
			id = al.ID
		}
	}
	a.mu.Unlock()
	if id == "" {
		t.Fatal("тревога не поднялась")
	}

	// «Подтвердить все» — без легитимации
	a.Ack("")
	if a.Settings().LegitBackups != "" {
		t.Fatalf("массовое подтверждение легитимировало: %q", a.Settings().LegitBackups)
	}

	a.Ack(id)
	if got := a.Settings().LegitBackups; got != "Vinchin: SRV-1C" {
		t.Fatalf("LegitBackups = %q", got)
	}
	a.mu.RLock()
	act := map[string]bool{}
	for _, al := range a.alerts {
		if al.Active {
			act[al.Key] = true
		}
	}
	a.mu.RUnlock()
	if act["agent:a1:backup:Vinchin: SRV-1C"] || act["agent:a2:backup:Vinchin: SRV-1C"] {
		t.Fatalf("тревоги источника у всех клиентов должны закрыться: %v", act)
	}
	if !act["agent:a1:backup:Veeam"] || !act["agent:a1:disk:C"] {
		t.Fatalf("посторонние тревоги закрывать нельзя: %v", act)
	}

	// дальше вердикт «подтверждено» — тревога не поднимается
	b := report.Backup{Name: "Vinchin: SRV-1C", Kind: "vinchin", Result: "Failed", LastRun: time.Now().Add(-time.Hour)}
	v := backupVerdict(b, a.Settings(), time.Now())
	if v.Sev != "ok" || v.Status != "подтверждено" {
		t.Fatalf("вердикт: %+v", v)
	}
	if v2 := backupVerdict(report.Backup{Name: "Veeam", Kind: "vinchin", Result: "Failed", LastRun: time.Now().Add(-time.Hour)}, a.Settings(), time.Now()); v2.Sev == "ok" {
		t.Fatalf("чужой источник не должен легитимироваться: %+v", v2)
	}
}
