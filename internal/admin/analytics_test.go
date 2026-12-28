package admin

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// analyticsApp — три организации: «Альфа» с отказом диска и перегревом,
// «Бета» с одной важной тревогой, «Гамма» без проблем.
func analyticsApp(t *testing.T, now time.Time) *App {
	t.Helper()
	a := newTestApp(t)
	a.data.Settings.OrgName = "ООО «Сервис»"
	a.data.Clients = append(a.data.Clients,
		&Client{ID: "c1", Name: "Альфа", LegalName: "ОАО «Альфа»", Address: "г. Минск, ул. Ленина, 1",
			Contacts: []Contact{{Name: "Петров П.П.", Role: "бухгалтер"}, {Name: "Иванов И.И.", Role: "Директор", Email: "boss@alfa.by"}}},
		&Client{ID: "c2", Name: "Бета"},
		&Client{ID: "c3", Name: "Гамма"})
	srv := &AgentRec{ID: "hw1", ClientID: "c1", Hostname: "esx1", Source: "hardware",
		Report: &report.Report{Hardware: &report.Hardware{Source: "esxi", Vendor: "Dell Inc.", Model: "PowerEdge R740", Serial: "ABC123",
			Controllers: []report.HWController{{ID: "ctl0", Name: "PERC H730P", Model: "PERC H730P Mini", Battery: "BBU"}},
			Disks: []report.HWDisk{
				{ID: "d0", Name: "Disk 0", Slot: "Bay 0", Model: "ST600MM0208", Serial: "S0", Size: 600e9, Media: "HDD", LifeLeft: -1},
				{ID: "d1", Name: "Disk 1", Slot: "Bay 1", Model: "ST600MM0208", Serial: "S1", Size: 600e9, Media: "HDD", LifeLeft: -1, Status: "critical"},
			}}}}
	srv.Room = roomHistory(now, 24, 72)
	for i := 6; i >= 1; i-- { // последние 6 часов — жара
		srv.Room.Pts = append(srv.Room.Pts, RoomPoint{T: now.Add(-time.Duration(i) * time.Hour).Truncate(time.Hour), C: 36})
	}
	srv.Room.Now, srv.Room.At = 36, now
	a.agents[srv.ID] = srv
	ago := func(h int) time.Time { return now.Add(-time.Duration(h) * time.Hour) }
	end := func(h int) *time.Time { t := ago(h); return &t }
	a.incidents = append(a.incidents,
		&Incident{ID: "i1", Key: "agent:hw1:raid:disk:d1", ClientID: "c1", AgentID: "hw1", Severity: "critical", Title: "esx1: отказ диска Disk 1", Start: ago(30)},
		&Incident{ID: "i2", Key: "agent:hw1:room:hot", ClientID: "c1", AgentID: "hw1", Severity: "warning", Title: "esx1: температура в серверной 36 °C", Start: ago(6)},
		&Incident{ID: "i3", Key: "agent:hw1:room:hot", ClientID: "c1", AgentID: "hw1", Severity: "warning", Title: "esx1: температура в серверной 33 °C", Start: ago(50), End: end(48)},
		&Incident{ID: "i4", Key: "agent:b1:smart:wear:X", ClientID: "c2", Severity: "warning", Title: "srv: ресурс SSD", Start: ago(10), End: end(9)},
		// не считаются: принятая «✅ ОК», закрытая обслуживанием, вне периода, без клиента
		&Incident{ID: "i5", Key: "agent:b1:cpu", ClientID: "c2", Severity: "critical", Title: "x", Start: ago(5), End: end(4), Closed: "approved"},
		&Incident{ID: "i6", Key: "agent:b1:cpu", ClientID: "c2", Severity: "critical", Title: "x", Start: ago(5), End: end(4), Closed: "silent"},
		&Incident{ID: "i7", Key: "agent:b1:cpu", ClientID: "c2", Severity: "critical", Title: "x", Start: ago(24 * 20)},
		&Incident{ID: "i8", Key: "agent:b1:cpu", Severity: "critical", Title: "x", Start: ago(3)})
	a.alerts = append(a.alerts,
		&Alert{ID: "a1", Key: "agent:hw1:raid:disk:d1", ClientID: "c1", Severity: "critical", Title: "esx1: отказ диска Disk 1", Active: true, Since: ago(30)},
		&Alert{ID: "a2", Key: "agent:hw1:raid:vol:v0", ClientID: "c1", Severity: "critical", Title: "esx1: RAID-массив деградирован", Active: true, Since: ago(30)},
		&Alert{ID: "a3", Key: "agent:hw1:raid:bat:ctl0", ClientID: "c1", Severity: "warning", Title: "esx1: батарея кэша", Active: true, Since: ago(5)},
		&Alert{ID: "a4", Key: "agent:hw1:room:hot", ClientID: "c1", Severity: "warning", Title: "esx1: температура в серверной 36 °C", Active: true, Since: ago(6)},
		&Alert{ID: "a5", Key: "agent:hw1:cpu", ClientID: "c1", Severity: "warning", Title: "esx1: загрузка CPU", Active: true, Since: ago(1)},
		&Alert{ID: "a6", Key: "agent:hw1:psu:redund", ClientID: "c1", Severity: "critical", Title: "принято", Active: true, Approved: true, Since: ago(1)})
	return a
}

func TestAnalyticsRating(t *testing.T) {
	now := time.Now()
	a := analyticsApp(t, now)
	w := httptest.NewRecorder()
	a.apiRating(w, httptest.NewRequest("GET", "/api/analytics/rating?days=7", nil))
	var d anRating
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatalf("json: %v; %.300s", err, w.Body.String())
	}
	if d.Total != 4 || d.Crit != 1 || d.Warn != 3 {
		t.Fatalf("итого: %d (%d/%d), ждали 4 (1/3)", d.Total, d.Crit, d.Warn)
	}
	if len(d.Clients) != 3 || d.Clients[0].Name != "Альфа" || d.Clients[1].Name != "Бета" || d.Clients[2].Score != 0 || d.Clients[2].Name != "Гамма" {
		t.Fatalf("рейтинг: %+v", d.Clients)
	}
	if d.Clients[0].Rank != 1 || d.Clients[0].Crit != 1 || d.Clients[0].Open != 2 {
		t.Fatalf("Альфа: %+v", d.Clients[0])
	}
	if len(d.Kinds) == 0 {
		t.Fatal("нет видов проблем")
	}
	// у всех видов по одной организации — выше тот, что чаще (перегрев, 2 раза)
	if d.Kinds[0].ID != "room" || d.Kinds[0].N != 2 || len(d.Kinds) != 3 {
		t.Fatalf("виды: %+v", d.Kinds)
	}
	if len(d.Repeats) != 1 || d.Repeats[0].N != 2 {
		t.Fatalf("повторы: %+v", d.Repeats)
	}
	// неделя — по дням
	if len(d.Timeline) < 7 || len(d.Timeline) > 8 {
		t.Fatalf("динамика: %d", len(d.Timeline))
	}
	w = httptest.NewRecorder()
	a.apiRating(w, httptest.NewRequest("GET", "/api/analytics/rating?period=year", nil))
	json.Unmarshal(w.Body.Bytes(), &d)
	if d.Days != 365 || d.Total != 5 || len(d.Timeline) < 12 || len(d.Timeline) > 13 {
		t.Fatalf("год: days=%d total=%d timeline=%d", d.Days, d.Total, len(d.Timeline))
	}

	w = httptest.NewRecorder()
	a.apiRatingReport(w, httptest.NewRequest("GET", "/api/analytics/report?days=30", nil))
	body := w.Body.String()
	checkLetterhead(t, "рейтинг", body)
	for _, want := range []string{`id="nm-an-data"`, `<script src="/analytics.js">`, `id="nm-print"`, "Альфа", "Рейтинг стабильности"} {
		if !strings.Contains(body, want) {
			t.Errorf("отчёт без %q", want)
		}
	}
	if strings.Contains(body, "<script>") {
		t.Error("встроенный скрипт в отчёте")
	}
}

// Имя организации с </script> не должно закрыть блок данных отчёта.
func TestAnalyticsReportEscaping(t *testing.T) {
	now := time.Now()
	a := analyticsApp(t, now)
	a.data.Clients[0].Name = `</script><script>alert(1)</script>`
	w := httptest.NewRecorder()
	a.apiRatingReport(w, httptest.NewRequest("GET", "/api/analytics/report?days=7", nil))
	if strings.Contains(w.Body.String(), "<script>alert(1)") {
		t.Fatal("имя организации вырвалось из JSON-блока")
	}
}

func TestEquipmentOrder(t *testing.T) {
	now := time.Now()
	a := analyticsApp(t, now)
	a.mu.RLock()
	items := a.equipmentLocked("", now)
	a.mu.RUnlock()
	var disk, bat, room *anEquip
	for i := range items {
		switch it := &items[i]; {
		case strings.HasPrefix(it.Item, "Жёсткий диск"):
			if disk != nil {
				t.Errorf("диск дважды: массив без отдельного отказа не нужен, если по диску есть тревога")
			}
			disk = it
		case strings.HasPrefix(it.Item, "Батарея"):
			bat = it
		case strings.Contains(it.Item, "кондиционер"):
			room = it
		case strings.Contains(it.Item, "Блок питания"):
			t.Error("принятая «✅ ОК» тревога попала в выписку")
		}
	}
	if len(items) != 3 || disk == nil || bat == nil || room == nil {
		t.Fatalf("позиции: %+v", items)
	}
	if disk.Model != "ST600MM0208" || disk.Urgency != "crit" || !strings.Contains(disk.Detail, "S/N S1") || !strings.Contains(disk.Detail, "Bay 1") ||
		disk.ServerModel != "Dell Inc. PowerEdge R740, S/N ABC123" || disk.Client != "Альфа" || disk.Repeats != 1 || disk.Why == "" {
		t.Fatalf("диск: %+v", *disk)
	}
	if items[0] != *disk {
		t.Fatal("немедленные позиции — первыми")
	}
	if !strings.Contains(bat.Model, "PERC H730P Mini") || bat.Urgency != "high" {
		t.Fatalf("батарея: %+v", *bat)
	}
	if !strings.Contains(room.Why, "кондиционер") || room.Server != "Серверное помещение" {
		t.Fatalf("серверная: %+v", *room)
	}

	w := httptest.NewRecorder()
	a.apiEquipmentReport(w, httptest.NewRequest("GET", "/api/analytics/equipment/report?client=c1", nil))
	body := w.Body.String()
	checkLetterhead(t, "выписка", body)
	for _, want := range []string{"Пояснительная записка к счёту №", "«___» ____________ 20___ г.", "Клиент", "ООО «Сервис»", "Итого к заказу", "ST600MM0208", "немедленно", `id="nm-print"`, "format=csv&amp;client=c1"} {
		if !strings.Contains(body, want) {
			t.Errorf("выписка без %q", want)
		}
	}
	if ci, pi := strings.Index(body, ">Клиент<"), strings.Index(body, ">Исполнитель"); ci < 0 || pi < ci {
		t.Error("в записке клиент должен быть над исполнителем")
	}
	w = httptest.NewRecorder()
	a.apiEquipmentReport(w, httptest.NewRequest("GET", "/api/analytics/equipment/report?client=c1&inv=17%2F2&invDate=2026-12-05", nil))
	if body := w.Body.String(); !strings.Contains(body, `contenteditable="true">17/2</span> от <span class="fill" contenteditable="true">05.12.2026</span>`) {
		t.Errorf("номер и дата счёта: %s", body[strings.Index(body, `class="title"`):][:400])
	}
	w = httptest.NewRecorder()
	a.apiEquipmentReport(w, httptest.NewRequest("GET", "/api/analytics/equipment/report?format=csv", nil))
	if csv := w.Body.String(); !strings.HasPrefix(csv, "\xef\xbb\xbfСрочность;") || !strings.Contains(csv, "ST600MM0208") {
		t.Fatalf("csv: %.200s", csv)
	}
	if csvSafe("=cmd|' /C calc'!A0") != "'=cmd|' /C calc'!A0" || csvSafe("esx1") != "esx1" {
		t.Fatal("csvSafe")
	}
}

func TestRoomLetter(t *testing.T) {
	now := time.Now()
	a := analyticsApp(t, now)
	w := httptest.NewRecorder()
	a.apiRoomClients(w, httptest.NewRequest("GET", "/api/analytics/room", nil))
	var d struct{ Items []anRoomClient }
	json.Unmarshal(w.Body.Bytes(), &d)
	if len(d.Items) != 1 || !d.Items[0].Need || d.Items[0].Max != 36 || d.Items[0].Alert != "warning" || d.Items[0].Over != 6 || d.Items[0].Incidents != 2 {
		t.Fatalf("серверные: %+v", d.Items)
	}
	w = httptest.NewRecorder()
	a.apiRoomLetter(w, httptest.NewRequest("GET", "/api/analytics/room/letter?client=c1", nil))
	body := w.Body.String()
	checkLetterhead(t, "письмо", body)
	for _, want := range []string{"ОАО «Альфа»", "г. Минск, ул. Ленина, 1", "Иванов И.И.", "boss@alfa.by", "ООО «Сервис»",
		"36,0 °C", "18–27 °C", "неотложном порядке", "Приложение 1", "<svg", "<polyline", "порог", `id="nm-print"`} {
		if !strings.Contains(body, want) {
			t.Errorf("письмо без %q", want)
		}
	}
	if strings.Contains(body, "Петров") {
		t.Error("адресат — руководитель из контактов, а не первый контакт")
	}
	w = httptest.NewRecorder()
	a.apiRoomLetter(w, httptest.NewRequest("GET", "/api/analytics/room/letter?client=c2", nil))
	if w.Code != 404 {
		t.Fatalf("без датчиков: %d", w.Code)
	}
}
