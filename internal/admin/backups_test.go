package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestBackupVerdict(t *testing.T) {
	now := time.Now()
	s := Settings{BackupMaxAgeHours: 30}
	fresh := report.Backup{Name: "1C", Kind: "folder", Path: `D:\Backup`, Last: now.Add(-2 * time.Hour), MaxAgeH: 26, Sized: true,
		NewestSize: 100 << 20, TypicalSize: 110 << 20, Similar: 5, Free: 500 << 30, Total: 1 << 40}
	cases := []struct {
		name   string
		mod    func(b *report.Backup)
		sev    string
		status string
	}{
		{"ok", func(b *report.Backup) {}, "ok", "в норме"},
		{"error", func(b *report.Backup) { b.Error = "папка не найдена" }, "warning", "не проверить"},
		{"failed", func(b *report.Backup) { b.Result = "Failed" }, "critical", "ошибка"},
		{"none", func(b *report.Backup) { b.Last = time.Time{} }, "critical", "нет копий"},
		{"stale", func(b *report.Backup) { b.Last = now.Add(-30 * time.Hour) }, "warning", "устарела"},
		{"very stale", func(b *report.Backup) { b.Last = now.Add(-60 * time.Hour) }, "critical", "устарела"},
		{"empty", func(b *report.Backup) { b.NewestSize = 0 }, "critical", "пустой файл"},
		{"empty but growing", func(b *report.Backup) { b.NewestSize, b.Growing = 0, true }, "ok", "в норме"},
		{"old agent: size unknown", func(b *report.Backup) { b.NewestSize, b.Sized = 0, false }, "ok", "в норме"},
		{"below minimum", func(b *report.Backup) { b.MinMB = 500 }, "critical", "слишком мала"},
		{"half of usual", func(b *report.Backup) { b.NewestSize = 40 << 20 }, "warning", "меньше обычного"},
		{"tenth of usual", func(b *report.Backup) { b.NewestSize = 5 << 20 }, "critical", "меньше обычного"},
		{"tiny series ignored", func(b *report.Backup) { b.NewestSize, b.TypicalSize = 10, 900<<10 }, "ok", "в норме"},
		{"warning result", func(b *report.Backup) { b.Result = "Warning" }, "warning", "предупреждение"},
		{"won't fit", func(b *report.Backup) { b.Free = 50 << 20 }, "warning", "мало места"},
		{"task: no age check", func(b *report.Backup) { b.Kind, b.NoAge, b.Last, b.Sized = "task", true, time.Time{}, false }, "ok", "в норме"},
	}
	for _, c := range cases {
		b := fresh
		c.mod(&b)
		v := backupVerdict(b, s, now)
		if v.Sev != c.sev || v.Status != c.status {
			t.Errorf("%s: got %s/%s (%s), want %s/%s", c.name, v.Sev, v.Status, v.Message, c.sev, c.status)
		}
		if v.Sev != "ok" && (v.Title == "" || v.Message == "") {
			t.Errorf("%s: empty title/message", c.name)
		}
	}
}

func TestBackupJobsAndTelegram(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	a.mu.Lock()
	c := &Client{ID: "c1", Name: "Ромашка"}
	a.data.Clients = append(a.data.Clients, c)
	a.data.Settings.IgnoredBackups = "Задание: Архив*"
	a.agents["ag1"] = &AgentRec{ID: "ag1", Hostname: "SRV-1C", ClientID: "c1", LastSeen: now, Report: &report.Report{Backups: []report.Backup{
		{Name: "Бэкап 1С", Kind: "folder", Last: now.Add(-time.Hour), Sized: true, NewestSize: 0},
		{Name: "Veeam: Daily", Kind: "veeam", Last: now.Add(-time.Hour), Result: "Success"},
		{Name: "Задание: Архив фото", Kind: "task", NoAge: true, Result: "Failed", Code: "1"},
	}}}
	raised := map[string]string{}
	a.analyzeBackupsLocked(a.agents["ag1"], a.data.Settings, func(kind, sev, title, msg string) { raised[kind] = sev })
	jobs := a.backupJobsLocked()
	a.mu.Unlock()
	if len(raised) != 1 || raised["backup:Бэкап 1С"] != "critical" {
		t.Fatalf("alerts: %v", raised)
	}
	if len(jobs) != 3 || jobs[0].Name != "Бэкап 1С" || jobs[0].Verdict.Sev != "critical" || jobs[0].Client != "Ромашка" {
		t.Fatalf("jobs order: %+v", jobs)
	}
	ign := false
	for _, j := range jobs {
		if j.Name == "Задание: Архив фото" {
			ign = j.Ignored
		}
	}
	if !ign {
		t.Fatal("ignored job not marked")
	}
	txt := a.tgCommand("/backups")
	for _, want := range []string{"Ромашка", "SRV-1C", "Бэкап 1С", "пустой файл", "Всего: 2, в норме: 1", "не отслеживаются: 1"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("telegram text lacks %q:\n%s", want, txt)
		}
	}
}
