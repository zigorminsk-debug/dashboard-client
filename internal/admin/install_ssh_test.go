package admin

import (
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// TestLanMergeSSH — сервер не терял флаг SSH из скана: агент 1.0.197+ проверяет
// порт 22 у каждого найденного устройства и присылает флаг в отчёте, но
// mergeLanLocked не копировал его в базу устройств — бейджа «SSH» не было ни у
// одного устройства, и «⬇ Агент» всегда предлагал установку через WMI/ADMIN$
// даже для точно открытого SSH (Vinchin и другие Linux-серверы). Гейт по
// версии: скан агента до 1.0.197 порт 22 не проверял и не должен затирать
// флаг, найденный сканом нового агента (как у SMB с 1.0.40).
func TestLanMergeSSH(t *testing.T) {
	a, dc := installSetup(t)
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.findClient("c1")

	// новый агент увидел SSH на 10.254.100.234
	dc.Report.AgentVersion = "1.0.199"
	r := relayReport("SRV-DC01", "mid-dc")
	r.AgentVersion = "1.0.199"
	r.LanDevices = []report.LanDevice{{IP: "10.254.100.234", Name: "VINCHIN", SSH: true}}
	a.mergeLanLocked(c, dc, r, time.Now())
	d := a.lan["c1"].Devices[len(a.lan["c1"].Devices)-1]
	if d.IP != "10.254.100.234" || !d.SSH {
		t.Fatalf("после скана нового агента SSH не сохранён: %+v", d)
	}

	// скан старого агента (порт 22 не проверял) не затирает флаг
	dc.Report.AgentVersion = "1.0.196"
	r.LanDevices = []report.LanDevice{{IP: "10.254.100.234", Name: "VINCHIN"}}
	a.mergeLanLocked(c, dc, r, time.Now())
	for _, x := range a.lan["c1"].Devices {
		if x.IP == "10.254.100.234" && !x.SSH {
			t.Fatal("скан старого агента затёр флаг SSH")
		}
	}

	// новый агент не увидел SSH (порт закрыт) — флаг снимается
	dc.Report.AgentVersion = "1.0.199"
	r.LanDevices = []report.LanDevice{{IP: "10.254.100.234", Name: "VINCHIN"}}
	a.mergeLanLocked(c, dc, r, time.Now())
	for _, x := range a.lan["c1"].Devices {
		if x.IP == "10.254.100.234" && x.SSH {
			t.Fatal("скан нового агента без ответа на порт 22 должен снять флаг SSH")
		}
	}
}
