package agent

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

func TestParseWUScan(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	out := "SRC\twsus=http://wsus:8530\r\n" +
		"LAST\tt=2026-11-12T03:10:00Z\ttitle=2026-11 Cumulative Update KB5050001\n" +
		"LAST\tt=2026-10-15T03:10:00Z\ttitle=old\n" +
		"WU\ttitle=Обновление аналитики системы безопасности для Microsoft Defender Antivirus - KB2267602\tkb=2267602\tsec=0\n" +
		"WU\ttitle=Office update\tkb=5002600\tsev=\tsec=0\tsize=10485760\tdl=0\trb=0\n" +
		"WU\ttitle=2026-12 Cumulative Update\tkb=5050002\tsev=Critical\tsec=1\tsize=734003200\tdl=1\trb=1\n" +
		"END\tok=1\n"
	w := parseWUScan(out, now)
	if w.Pending != 2 || w.Security != 1 || w.WSUS != "http://wsus:8530" || w.Error != "" || !w.CheckedAt.Equal(now) {
		t.Fatalf("%+v", w)
	}
	if !w.LastInstall.Equal(time.Date(2026, 11, 12, 3, 10, 0, 0, time.UTC)) || !strings.Contains(w.LastTitle, "KB5050001") {
		t.Errorf("last: %v %q", w.LastInstall, w.LastTitle)
	}
	if it := w.Items[0]; it.KB != "KB5050002" || !it.Security || !it.Downloaded || !it.Reboot || it.SizeMB != 700 {
		t.Errorf("first item: %+v", it)
	}
	e := parseWUScan("ERR\tmsg=Exception from HRESULT: 0x8024402C\tcode=0x8024402C\n", now)
	if !strings.Contains(e.Error, "нет связи с серверами обновлений") || !e.CheckedAt.IsZero() {
		t.Errorf("error: %+v", e)
	}
	if e := parseWUScan("", now); e.Error == "" {
		t.Error("no END must be an error")
	}
}

func TestParseWUArg(t *testing.T) {
	now := time.Now()
	at := now.Add(10 * time.Hour).Unix()
	j, err := parseWUArg("at="+strconv.FormatInt(at, 10)+";reboot=1;warn=30", now)
	if err != nil || !j.Reboot || j.WarnMin != 30 || j.At.Unix() != at {
		t.Fatalf("%+v %v", j, err)
	}
	for _, bad := range []string{"", "at=x", "at=" + strconv.FormatInt(now.Add(-time.Hour).Unix(), 10), "at=" + strconv.FormatInt(now.Add(9*24*time.Hour).Unix(), 10),
		"at=" + strconv.FormatInt(at, 10) + ";warn=500"} {
		if _, err := parseWUArg(bad, now); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func wuTestMon(t *testing.T) (*wuMonitor, *time.Time) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 4, 22, 0, 0, 0, time.UTC)
	m := newWUMonitor(dir)
	m.now = func() time.Time { return now }
	return m, &now
}

func TestWUJobInstallReboot(t *testing.T) {
	m, now := wuTestMon(t)
	var rebootWarn int
	var rebootText string
	wuInstallFn = func() (string, error) {
		return "FOUND\tn=3\nDL\trc=2\nRES\ttitle=A\trc=2\nRES\ttitle=B\trc=3\nRES\ttitle=C\trc=4\nINST\trc=3\treboot=1\nEND\tok=1\n", nil
	}
	wuRebootFn = func(w int, text string) (string, error) { rebootWarn, rebootText = w, text; return "", nil }
	defer func() { wuInstallFn, wuRebootFn = wuInstallOS, wuRebootOS }()
	at := now.Add(4 * time.Hour)
	msg, err := m.schedule("cmd1", "at="+strconv.FormatInt(at.Unix(), 10)+";reboot=1;warn=15")
	if err != nil || !strings.Contains(msg, "запланирована") {
		t.Fatal(msg, err)
	}
	if m.due() {
		t.Fatal("due before the time")
	}
	*now = at.Add(time.Minute)
	if !m.due() {
		t.Fatal("not due")
	}
	m.install()
	j := m.job
	if j.State != "rebooting" || j.Installed != 2 || j.Failed != 1 || !j.NeedReboot || rebootWarn != 15 || !strings.Contains(rebootText, "15 мин") {
		t.Fatalf("%+v warn=%d", j, rebootWarn)
	}
	rep := &report.Report{}
	m.attach(rep)
	if rep.WinUpdate == nil || rep.WinUpdate.Job == nil || rep.WinUpdate.Job.State != "rebooting" {
		t.Fatalf("attach: %+v", rep.WinUpdate)
	}
	// the agent starts again after the restart
	wuUptimeFn = func() time.Duration { return 5 * time.Minute }
	defer func() { wuUptimeFn = winapi.Uptime }()
	*now = now.Add(20 * time.Minute)
	m2 := newWUMonitorAt(filepath.Dir(m.path), m.now)
	if m2.job == nil || m2.job.State != "done" || !strings.Contains(m2.job.Message, "перезагружен") {
		t.Fatalf("after restart: %+v", m2.job)
	}
}

func TestWUJobNoRebootMissedCancel(t *testing.T) {
	m, now := wuTestMon(t)
	wuInstallFn = func() (string, error) {
		return "FOUND\tn=1\nRES\ttitle=A\trc=2\nINST\trc=2\treboot=1\nEND\tok=1\n", nil
	}
	wuRebootFn = func(int, string) (string, error) { t.Fatal("must not reboot"); return "", nil }
	defer func() { wuInstallFn, wuRebootFn = wuInstallOS, wuRebootOS }()
	m.schedule("c1", "at="+strconv.FormatInt(now.Unix(), 10)+";reboot=0")
	if !m.due() {
		t.Fatal("not due")
	}
	m.install()
	if m.job.State != "done" || !strings.Contains(m.job.Message, "Нужна перезагрузка") {
		t.Fatalf("%+v", m.job)
	}
	// missed: the computer was off at the time
	m.schedule("c2", "at="+strconv.FormatInt(now.Add(time.Hour).Unix(), 10))
	*now = now.Add(8 * time.Hour)
	if m.due() || m.job.State != "missed" {
		t.Fatalf("missed: %+v", m.job)
	}
	// cancel
	m.schedule("c3", "at="+strconv.FormatInt(now.Add(time.Hour).Unix(), 10))
	if _, err := m.cancel(); err != nil || m.job.State != "cancelled" {
		t.Fatalf("cancel: %v %+v", err, m.job)
	}
	if _, err := m.cancel(); err == nil {
		t.Error("second cancel accepted")
	}
	// nothing to install / an error
	wuInstallFn = func() (string, error) { return "FOUND\tn=0\nEND\tok=1\n", nil }
	m.schedule("c4", "at="+strconv.FormatInt(now.Unix(), 10))
	m.due()
	m.install()
	if m.job.State != "done" || m.job.Message != "Все обновления уже установлены" {
		t.Fatalf("%+v", m.job)
	}
	wuInstallFn = func() (string, error) { return "ERR\tmsg=boom\tcode=0x80070422\n", nil }
	m.schedule("c5", "at="+strconv.FormatInt(now.Unix(), 10))
	m.due()
	m.install()
	if m.job.State != "failed" || !strings.Contains(m.job.Message, "отключена") {
		t.Fatalf("%+v", m.job)
	}
}

func TestWUScanKeepsListOnError(t *testing.T) {
	m, _ := wuTestMon(t)
	wuScanFn = func() (string, error) { return "WU\ttitle=X\tkb=1\tsec=1\nEND\tok=1\n", nil }
	defer func() { wuScanFn = wuScanOS }()
	m.scan()
	if m.last.Pending != 1 || m.last.Error != "" {
		t.Fatalf("%+v", m.last)
	}
	wuScanFn = func() (string, error) { return "ERR\tmsg=no net\tcode=0x80072EE2\n", nil }
	m.scan()
	if m.last.Pending != 1 || !strings.Contains(m.last.Error, "истекло время") {
		t.Fatalf("%+v", m.last)
	}
}

func TestWURunningInterrupted(t *testing.T) {
	m, _ := wuTestMon(t)
	m.job = &report.WUJob{ID: "x", State: "running"}
	m.saveLocked()
	m2 := newWUMonitor(filepath.Dir(m.path))
	if m2.job.State != "failed" || !strings.Contains(m2.job.Message, "прервана") {
		t.Fatalf("%+v", m2.job)
	}
}

// TestWUMonitorAlwaysCreated — 1.0.203 сделал wu nil на Linux (монитор не
// запускался), но select основного цикла читает wu.Wake — обращение к полю
// nil-структуры паниковало при первом проходе: Linux-агенты (Vinchin и др.)
// уходили в crash-loop с exit 2 и переставали присылать отчёты. Теперь объект
// создаётся всегда (Wake валиден), а не запускается только Loop и attach —
// этот тест фиксирует контракт.
func TestWUMonitorAlwaysCreated(t *testing.T) {
	m := newWUMonitorAt(t.TempDir(), time.Now)
	if m == nil || m.Wake == nil {
		t.Fatal("wuMonitor (и его Wake) должен создаваться всегда — select основного цикла читает wu.Wake")
	}
	// select по nil-каналу безопасен только для приёма из готового канала:
	// проверяем, что чтение из m.Wake не паникует и не срабатывает мгновенно
	select {
	case <-m.Wake:
		t.Fatal("Wake не должен быть готов без wake()")
	case <-time.After(20 * time.Millisecond):
	}
}
