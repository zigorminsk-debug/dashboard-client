package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Выход пользователя останавливает его личные службы (суффикс — номер
// сеанса, здесь начинается с «1c»): это не службы 1С и не тревога. До 1.0.288
// суффикс совпадал с правилом «1С» и три такие службы поднимали «остановлены
// службы резервного копирования / баз данных / защиты».
func TestPerUserStopsNoAlert(t *testing.T) {
	at := time.Date(2026, 11, 29, 17, 40, 0, 0, time.UTC)
	tm := newThreatMonitor("")
	r := &threatRaw{At: at, NumCPU: 4, NetOK: true}
	for _, n := range []string{"CDPUserSvc_1c707c2e9", "OneSyncSvc_1c707c2e9", "WpnUserService_1c707c2e9", "Служба пользователя платформы подключённых устройств_1c707c2e9"} {
		r.Stops = append(r.Stops, rawEvent{Time: at, ID: 7036, Detail: n})
	}
	tm.update(r, 0, at)
	for _, f := range tm.findings() {
		if strings.HasPrefix(f.Key, "stops:") {
			t.Fatalf("выход пользователя поднял тревогу: %+v", f)
		}
	}
	// настоящие службы 1С и бэкапа по-прежнему опознаются
	got := backupStops([]rawEvent{{Detail: "1C:Enterprise 8.3 Server Agent (x86-64)"}, {Detail: "Агент сервера 1С:Предприятия 8.3"}, {Detail: "Veeam Backup Service"}, {Detail: "CDPUserSvc_1c707c2e9"}, {Detail: "Служба 1c707c2e9"}})
	if len(got) != 3 {
		t.Fatalf("backupStops: %v", got)
	}
	if b, l, ok := perUserSvc("OneSyncSvc_1C707C2E9"); !ok || b != "OneSyncSvc" || l != "1c707c2e9" {
		t.Fatalf("perUserSvc: %q %q %v", b, l, ok)
	}
	if _, _, ok := perUserSvc("SQL Server (MSSQLSERVER)"); ok {
		t.Fatal("обычная служба — не личная")
	}
}

func inqOut(lines ...string) string { return strings.Join(lines, "\n") + "\nEND\n" }

// Расследование: сеанс личных служб найден, пользователь вышел в момент
// остановки, адрес знаком — «признаков взлома не найдено, штатный выход».
func TestBuildInquiryBenign(t *testing.T) {
	at := time.Date(2026, 11, 29, 17, 40, 0, 0, time.UTC)
	raw := parseInquiry(inqOut(
		"LON\tt=2026-11-29T08:12:00Z\tu=RL\\kirilo\tlt=10\tip=178.120.56.94\tws=HOME\tlid=1c707c2e9",
		"LOFF\tt=2026-11-29T17:39:40Z\tu=RL\\kirilo\tlid=1c707c2e9\tid=4647",
		"IPH\tip=178.120.56.94\tn=20\tfirst=2026-11-01T09:00:00Z",
		"SVC\tn=Veeam Backup Service\tst=Running\tsm=Auto",
		"VSS\tn=4\tlast=2026-11-29T03:00:00Z",
		"DEF\trtp=0",
	))
	hist := []report.LogonEvent{{T: at.Add(-72 * time.Hour), User: `RL\kirilo`, Kind: "rdp", IP: "178.120.56.94"}, {T: at.Add(-48 * time.Hour), User: `RL\kirilo`, Kind: "rdp", IP: "178.120.56.94"}}
	st := &threatState{}
	facts, verdict, esc := buildInquiry(inqQuery{At: at, LUIDs: []string{"1c707c2e9"}, Services: []string{"Veeam Backup Service"}}, raw, hist, st, at)
	all := strings.Join(facts, "\n")
	if esc || !strings.HasPrefix(verdict, "Признаков взлома не найдено") || !strings.Contains(verdict, `выходом пользователя RL\kirilo`) {
		t.Fatalf("verdict %q esc %v\n%s", verdict, esc, all)
	}
	for _, want := range []string{"Сеанс _1c707c2e9", "RDP с 178.120.56.94", "пользователь вышел сам (4647)", "внешний адрес", "истории агента (90 дней): 2", "за 30 дней: 20", "Veeam Backup Service — работает", "Теневые копии тома: 4", "Новых служб за сутки нет", "Новых учётных записей"} {
		if !strings.Contains(all, want) {
			t.Errorf("нет %q в фактах:\n%s", want, all)
		}
	}
	if st.VSS != 4 {
		t.Errorf("число теневых копий не запомнено: %+v", st)
	}
}

// Явные признаки: подбор пароля с адреса входа, добавление в администраторы,
// очистка журнала, пропажа теневых копий — «требует проверки», важность
// повышается до критичной.
func TestBuildInquiryRed(t *testing.T) {
	at := time.Date(2026, 11, 29, 3, 10, 0, 0, time.UTC)
	raw := parseInquiry(inqOut(
		"LON\tt=2026-11-29T03:01:00Z\tu=SRV\\admin\tlt=10\tip=45.12.1.9\tws=X\tlid=3e7aa",
		"FAIL\tip=45.12.1.9\tn=340\tusers=admin, administrator\tlast=2026-11-29T03:00:00Z",
		"IPH\tip=45.12.1.9\tn=1\tfirst=2026-11-29T03:01:00Z",
		"ACC\tt=2026-11-29T03:05:00Z\tid=4732\ts=SRV\\admin\ttg=Администраторы\tm=SRV\\helper",
		"CLR\tt=2026-11-29T03:08:00Z\tid=1102",
		"VSS\tn=0\tlast=",
		"NSV\tt=2026-11-29T03:06:00Z\tn=upd\tp=C:\\ProgramData\\x\\svc.exe\ta=LocalSystem",
		"FIL\tp=C:\\Users\\Public\\run.exe\ts=204800\tt=2026-11-29T03:04:00Z",
	))
	st := &threatState{VSS: 5, VSSAt: at.Add(-48 * time.Hour)}
	facts, verdict, esc := buildInquiry(inqQuery{At: at, Kind: "tamper"}, raw, nil, st, at)
	all := strings.Join(facts, "\n")
	if !esc || !strings.HasPrefix(verdict, "Требует проверки") {
		t.Fatalf("verdict %q esc %v\n%s", verdict, esc, all)
	}
	for _, want := range []string{"подбор пароля с 45.12.1.9", "нового внешнего адреса 45.12.1.9", "изменения учётных записей", "очистка журналов", "исчезли теневые копии (было 5)", "установлены новые службы", "новые исполняемые файлы"} {
		if !strings.Contains(verdict, want) {
			t.Errorf("нет %q в выводе: %s", want, verdict)
		}
	}
	if !strings.Contains(all, "→ «Администраторы»") || !strings.Contains(all, `C:\Users\Public\run.exe (200 КБ`) {
		t.Errorf("факты:\n%s", all)
	}
	// без ответа скрипта — честная строка, без вывода
	f, v, e := buildInquiry(inqQuery{At: at}, nil, nil, nil, at)
	if v != "" || e || len(f) != 1 || !strings.Contains(f[0], "не удалось") {
		t.Fatalf("nil raw: %v %q %v", f, v, e)
	}
}

// Находка ждёт фактов: findings её не отдаёт, пока расследование не готово
// (не дольше inqHold); потом она уходит с фактами и выводом. Остановленные
// службы и номера сеансов личных служб попадают в запрос.
func TestInquiryHoldAndAttach(t *testing.T) {
	now := time.Now().UTC()
	tm := newThreatMonitor("")
	var asked []inqQuery
	tm.inquire = func(q inqQuery) *inqRaw { asked = append(asked, q); return nil }
	r := &threatRaw{At: now, NumCPU: 4, NetOK: true}
	for _, n := range []string{"Veeam Backup Service", "SQL Server (MSSQLSERVER)", "Служба теневого копирования тома", "CDPUserSvc_1c707c2e9"} {
		r.Stops = append(r.Stops, rawEvent{Time: now, ID: 7036, Detail: n})
	}
	tm.update(r, 0, now)
	for _, f := range tm.findings() {
		if strings.HasPrefix(f.Key, "stops:") {
			t.Fatal("находка ушла до расследования")
		}
	}
	qs := tm.inquiryQueue(now)
	if len(qs) != 1 || len(qs[0].Services) != 3 || len(qs[0].LUIDs) != 1 || qs[0].LUIDs[0] != "1c707c2e9" {
		t.Fatalf("запрос: %+v", qs)
	}
	if again := tm.inquiryQueue(now); len(again) != 0 {
		t.Fatalf("повторный запуск: %+v", again)
	}
	raw := parseInquiry(inqOut("CLR\tt=" + now.Format(time.RFC3339) + "\tid=1102"))
	tm.attachInquiry(qs[0], raw, nil, now)
	var got *report.ThreatFinding
	for _, f := range tm.findings() {
		if strings.HasPrefix(f.Key, "stops:") {
			f := f
			got = &f
		}
	}
	if got == nil || !strings.HasPrefix(got.Verdict, "Требует проверки") || len(got.Facts) == 0 || got.Sev != "critical" {
		t.Fatalf("находка после расследования: %+v", got)
	}
	// не больше inqPerHour расследований в час — остальные уходят сразу
	tm2 := newThreatMonitor("")
	tm2.inquire = func(q inqQuery) *inqRaw { return nil }
	for i := 0; i < inqPerHour+3; i++ {
		tm2.addEvent(report.ThreatFinding{Key: "k" + string(rune('a'+i)), Kind: "tamper", Sev: "warning", Event: true, Time: now}, now)
	}
	if n := len(tm2.inqPend); n != inqPerHour {
		t.Fatalf("в очереди %d, ждали %d", n, inqPerHour)
	}
	// без расследователя (не Windows) — ничего не придерживается
	tm3 := newThreatMonitor("")
	tm3.addEvent(report.ThreatFinding{Key: "x", Kind: "tamper", Event: true, Time: now}, now)
	if len(tm3.findings()) != 1 {
		t.Fatal("без расследования находка должна уходить сразу")
	}
}
