package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

func TestParseNetGuard(t *testing.T) {
	out := strings.Join([]string{
		"AUD\tlogon=Failure\tfileshare=Success and Failure\tdetailed=No Auditing",
		"EV\tid=5140\tt=2026-11-29T10:00:01Z\tuser=CORP\\ivanov\tip=::ffff:10.0.0.50\tshare=Docs",
		"EV\tid=5145\tt=2026-11-29T10:00:02Z\tuser=CORP\\ivanov\tip=10.0.0.50\tshare=Docs\tpath=Зарплата.xlsx\tmask=0x10080",
		"EV\tid=4625\tt=2026-11-29T10:00:03Z\tuser=admin\tip=10.0.0.66\tws=PC-7\tlt=3\tstatus=0xc000006d\tsub=0xC000006A",
		"EV\tid=4771\tt=2026-11-29T10:00:04Z\tuser=petrov\tip=10.0.0.9\tstatus=0x18",
		"EV\tid=4740\tt=2026-11-29T10:00:05Z\tuser=petrov\tws=PC-9",
		"EV\tid=1102\tt=2026-11-29T10:00:06Z\tuser=CORP\\x",
		"EV\tid=9999\tt=2026-11-29T10:00:06Z",
		"EV\tid=4625\tt=garbage",
		"ERR\tmsg=что-то",
		"END\tok=1",
	}, "\r\n")
	rd := parseNetGuard([]byte(out), "FS01")
	if len(rd.Events) != 6 {
		t.Fatalf("events: %d %+v", len(rd.Events), rd.Events)
	}
	if e := rd.Events[0]; e.Kind != report.NGShareAccess || e.IP != "10.0.0.50" || e.Share != "Docs" {
		t.Errorf("5140: %+v", e)
	}
	if e := rd.Events[1]; e.Kind != report.NGShareDeny || e.X != "удаление" || e.Path != "Зарплата.xlsx" {
		t.Errorf("5145: %+v", e)
	}
	if e := rd.Events[2]; e.Kind != report.NGLogonFail || e.X != "неверный пароль; сетевой вход" || e.WS != "PC-7" {
		t.Errorf("4625: %+v", e)
	}
	if e := rd.Events[3]; e.X != "Kerberos: неверный пароль" {
		t.Errorf("4771: %+v", e)
	}
	if rd.Events[4].Kind != report.NGLockout || rd.Events[5].Kind != report.NGLogCleared {
		t.Errorf("kinds: %+v", rd.Events[4:])
	}
	if rd.Audit["fileshare"] != "Success and Failure" || len(rd.Errs) != 1 {
		t.Errorf("audit/errs: %v %v", rd.Audit, rd.Errs)
	}
	if ngAuditOK(rd.Audit, true) || !ngAuditOK(rd.Audit, false) {
		t.Error("detailed share audit is off: not OK with shares, OK without")
	}
}

func TestNGAggregate(t *testing.T) {
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	raw := []ngRaw{
		{T: base.Add(5 * time.Minute), Kind: report.NGLogonFail, User: "admin", IP: "10.0.0.66"},
		{T: base.Add(1 * time.Minute), Kind: report.NGLogonFail, User: "ADMIN", IP: "10.0.0.66"},
		{T: base.Add(50 * time.Minute), Kind: report.NGLogonFail, User: "admin", IP: "10.0.0.66"},
		{T: base.Add(70 * time.Minute), Kind: report.NGLogonFail, User: "admin", IP: "10.0.0.66"}, // следующий час
		{T: base, Kind: report.NGShareAccess, Share: "Other"},                                     // не выбрана
		{T: base, Kind: report.NGShareAccess, Share: "docs", User: "u"},
	}
	evs := ngAggregate(raw, []string{"Docs"})
	if len(evs) != 3 {
		t.Fatalf("got %d: %+v", len(evs), evs)
	}
	var fail report.NetGuardEvent
	for _, e := range evs {
		if e.Kind == report.NGLogonFail && e.Count == 3 {
			fail = e
		}
	}
	if !fail.T.Equal(base.Add(time.Minute)) || !fail.Last.Equal(base.Add(50*time.Minute)) {
		t.Fatalf("first/last: %+v", fail)
	}
	for _, e := range evs {
		if e.ID == "" {
			t.Fatal("ids")
		}
	}
}

func TestNGStoreQuery(t *testing.T) {
	dir := t.TempDir()
	m := newNGMonitor(dir)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.Local)
	m.now = func() time.Time { return now }
	old := report.NetGuardEvent{ID: "old", T: now.AddDate(0, 0, -200), Kind: report.NGLogonFail, User: "x"}
	items := []report.NetGuardEvent{
		{ID: "a", T: now.Add(-2 * time.Hour), Kind: report.NGShareDeny, Host: "FS01", User: "CORP\\ivanov", IP: "10.0.0.50", Share: "Бухгалтерия", Path: "Зарплата.xlsx", Count: 4},
		{ID: "b", T: now.Add(-26 * time.Hour), Kind: report.NGLogonFail, Host: "FS01", User: "admin", IP: "10.0.0.66", Count: 30},
		{ID: "c", T: now.Add(-1 * time.Hour), Kind: report.NGDeviceNew, IP: "10.0.0.77", MAC: "00:AA", Text: "TP-Link"},
		old,
	}
	if !m.store(&report.NetGuardStoreReq{ID: "B1", Keep: 365, Items: items}) {
		t.Fatal("first store must ack")
	}
	if m.store(&report.NetGuardStoreReq{ID: "B1", Keep: 365, Items: items}) {
		t.Fatal("the same batch: no new ack")
	}
	days, _ := ngDayFiles(filepath.Join(dir, "netguard"))
	if len(days) != 3 {
		t.Fatalf("day files: %v", days)
	}
	// срок 90 дней: файл 200-дневной давности удаляется
	m.store(&report.NetGuardStoreReq{ID: "B2", Keep: 10}) // зажимается до 90
	m.mu.Lock()
	m.pruneLocked(true)
	st := m.storeStateLocked()
	m.mu.Unlock()
	if st.Keep != 90 || st.Days != 2 || st.Ack != "B2" {
		t.Fatalf("state: %+v", st)
	}
	d := ngQuery(filepath.Join(dir, "netguard"), report.NetGuardQuery{ID: "q", From: now.AddDate(0, 0, -7), To: now})
	if d.Total != 35 || d.Matched != 3 || len(d.Items) != 3 || d.Items[0].ID != "c" {
		t.Fatalf("query all: total=%d rows=%d items=%+v", d.Total, d.Matched, d.Items)
	}
	if d.Kinds[report.NGLogonFail] != 30 || len(d.Users) != 2 || d.Users[0].Key != "admin" {
		t.Fatalf("summary: %+v %+v", d.Kinds, d.Users)
	}
	if d.ByHour[10] != 34 || d.ByHour[11] != 1 { // 10:00 сегодня и вчера, 11:00
		t.Fatalf("by hour: %v", d.ByHour)
	}
	d = ngQuery(filepath.Join(dir, "netguard"), report.NetGuardQuery{ID: "q", From: now.AddDate(0, 0, -7), To: now, Q: "зарплата ivanov"})
	if d.Matched != 1 || d.Items[0].ID != "a" || d.Shares[0].Key != `FS01\Бухгалтерия` {
		t.Fatalf("search: %+v", d)
	}
	d = ngQuery(filepath.Join(dir, "netguard"), report.NetGuardQuery{ID: "q", From: now.AddDate(0, 0, -7), To: now, Share: `fs01\бухгалтерия`, Max: 1})
	if d.Matched != 1 {
		t.Fatalf("share filter: %+v", d)
	}
	d = ngQuery(filepath.Join(dir, "netguard"), report.NetGuardQuery{ID: "q", From: now.AddDate(0, 0, -7), To: now, Max: 1})
	if len(d.Items) != 1 || !d.Truncated {
		t.Fatalf("max: %+v", d)
	}
	// состояние переживает перезапуск
	m2 := newNGMonitor(dir)
	if m2.storeAck != "B2" || m2.keep != 90 {
		t.Fatalf("reload: %q %d", m2.storeAck, m2.keep)
	}
	if fi, err := os.Stat(filepath.Join(dir, "netguard.json")); err != nil || fi.Size() == 0 {
		t.Fatal("state file")
	}
}

func TestNGAttachSent(t *testing.T) {
	m := newNGMonitor(t.TempDir())
	m.collect = func(since time.Time, watch []string) (*ngRead, error) {
		return &ngRead{Events: []ngRaw{{T: time.Now(), Kind: report.NGLogonFail, User: "u", IP: "10.0.0.1"}},
			Shares: []report.NetGuardShare{{Name: "Docs", Local: true}}}, nil
	}
	m.setCfg(&report.NetGuardCfg{On: true, Shares: []string{"Docs"}})
	m.readOnce()
	rep := &report.Report{}
	m.attach(rep)
	if !rep.NetGuardOK || !rep.NetGuardCollect || rep.NetGuard == nil || len(rep.NetGuard.Events) != 1 || len(rep.NetGuard.Shares) != 1 {
		t.Fatalf("attach: %+v", rep.NetGuard)
	}
	m.sent()
	rep = &report.Report{}
	m.attach(rep)
	if len(rep.NetGuard.Events) != 0 {
		t.Fatal("sent events must leave the queue")
	}
	// отправка не удалась — события остаются
	m.readOnce()
	m.attach(&report.Report{})
	rep = &report.Report{}
	m.attach(rep)
	if len(rep.NetGuard.Events) != 1 {
		t.Fatal("unsent events stay until the server accepts them")
	}
	// выключено: ничего не шлётся
	m.sent()
	m.setCfg(nil)
	rep = &report.Report{}
	m.attach(rep)
	if rep.NetGuard != nil {
		t.Fatal("off: no data")
	}
}

func TestNGScan(t *testing.T) {
	enum := func(host string) ([]winapi.Share, error) {
		switch host {
		case "":
			return []winapi.Share{{Name: "Docs", Path: `D:\Docs`}, {Name: "C$", Type: winapi.ShareSpecial}, {Name: "IPC$", Type: winapi.ShareIPC | winapi.ShareSpecial}, {Name: "HP", Type: winapi.SharePrinter}}, nil
		case "10.0.0.5":
			return []winapi.Share{{Name: "Бухгалтерия"}}, nil
		case "10.0.0.6":
			return nil, &winapi.ShareError{Code: 5}
		}
		return nil, errors.New("x")
	}
	out := ngScan(enum, &report.NetGuardScanReq{ID: "s", Hosts: []string{"10.0.0.5", "10.0.0.6", "bad"}}, "GW")
	if len(out.Shares) != 2 || !out.Shares[0].Local || out.Shares[0].Path != `D:\Docs` || out.Shares[1].Host != "10.0.0.5" {
		t.Fatalf("shares: %+v", out.Shares)
	}
	if len(out.Errors) != 2 || !strings.Contains(strings.Join(out.Errors, " "), "доступ запрещён") {
		t.Fatalf("errors: %v", out.Errors)
	}
}
