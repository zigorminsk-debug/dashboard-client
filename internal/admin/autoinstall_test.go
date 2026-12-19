package admin

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func autoPost(a *App, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	a.apiAutoInstall(w, httptest.NewRequest("POST", "/api/autoinstall", bytes.NewBufferString(body)))
	return w
}

func autoGet(a *App) autoStatus {
	w := httptest.NewRecorder()
	a.apiAutoInstall(w, httptest.NewRequest("GET", "/api/autoinstall", nil))
	var st autoStatus
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		panic(err.Error() + ": " + w.Body.String())
	}
	return st
}

// autoEnable: включает режим с логином и паролем напрямую в настройках.
func autoEnable(a *App) {
	a.mu.Lock()
	a.data.Settings.AgentTLS = true
	a.data.Settings.AutoInstallOn = true
	a.data.Settings.AutoInstallUser = "admin"
	a.data.Settings.AutoInstallPass = "pw"
	a.mu.Unlock()
}

// POST: те же проверки, что у ручной установки (TLS, логин, пароль), и
// пароль не покидает сервер — в ответе только hasPass.
func TestAutoInstallSettings(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Settings.AgentTLS = false // пароль уходит только по TLS
	a.mu.Unlock()
	if w := autoPost(a, `{"on":true,"user":"admin","password":"pw"}`); w.Code != 400 {
		t.Fatalf("без TLS: %d %s", w.Code, w.Body)
	}
	a.mu.Lock()
	a.data.Settings.AgentTLS = true
	a.mu.Unlock()
	if w := autoPost(a, `{"on":true,"user":"","password":"pw"}`); w.Code != 400 {
		t.Fatalf("пустой логин принят: %s", w.Body)
	}
	w := autoPost(a, `{"on":true,"user":"admin","password":"pw"}`)
	if w.Code != 200 {
		t.Fatalf("включение: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "pw") {
		t.Fatal("пароль в ответе")
	}
	st := autoGet(a)
	if !st.On || st.User != "admin" || !st.HasPass {
		t.Fatalf("состояние: %+v", st)
	}
	if strings.Contains(w.Body.String(), `"password"`) {
		t.Fatal("поле пароля в GET")
	}
	// пустой пароль — сохранённый не затирается
	if w := autoPost(a, `{"on":true,"user":"admin","password":""}`); w.Code != 200 {
		t.Fatalf("пустой пароль: %d %s", w.Code, w.Body)
	}
	if st := autoGet(a); !st.HasPass {
		t.Fatal("сохранённый пароль потерян")
	}
	// выключение сохраняет учётные данные для следующего включения
	if w := autoPost(a, `{"on":false,"user":"","password":""}`); w.Code != 200 {
		t.Fatalf("выключение: %d %s", w.Code, w.Body)
	}
	st = autoGet(a)
	if st.On || st.User != "admin" || !st.HasPass {
		t.Fatalf("после выключения: %+v", st)
	}
}

// Новое устройство (New, SMB, IPv4) сразу получает команду установки —
// с признаком Auto; повтор в пределах паузы не шлёт вторую команду.
func TestAutoInstallQueuesNewDevice(t *testing.T) {
	a, _ := installSetup(t)
	autoEnable(a)
	a.mu.Lock()
	c := a.findClient("c1")
	d := a.lan["c1"].Devices[0]
	d.New, d.SMB = true, true
	a.autoInstallLocked(c, d, map[string]bool{})
	n := len(a.installs)
	a.mu.Unlock()
	if n != 1 {
		t.Fatalf("команда не поставлена: installs=%d", n)
	}
	v := lanGet(t, a)
	if len(v.Installs) != 1 || !v.Installs[0].Auto {
		t.Fatalf("прогресс: %+v", v.Installs)
	}
	if !v.AutoInstall {
		t.Fatal("lanView.autoInstall не отражает состояние")
	}
	// та же попытка сразу — пауза autoCooldown
	a.mu.Lock()
	a.autoInstallLocked(c, d, map[string]bool{})
	n = len(a.installs)
	a.mu.Unlock()
	if n != 1 {
		t.Fatalf("повтор без паузы: installs=%d", n)
	}
	// статус для кнопки: попытка видна
	st := autoGet(a)
	if len(st.Tries) != 1 || st.Tries[0].N != 1 {
		t.Fatalf("tries: %+v", st.Tries)
	}
}

// Не «компьютеры» и не новые — молча пропускаются.
func TestAutoInstallSkips(t *testing.T) {
	a, _ := installSetup(t)
	autoEnable(a)
	c := a.findClient("c1")
	cases := []struct {
		name string
		mut  func(*LanDevice)
	}{
		{"не новое", func(d *LanDevice) { d.New = false }},
		{"ИБП по SNMP", func(d *LanDevice) { d.SNMP = "ups" }},
		{"ESXi", func(d *LanDevice) { d.HW = "esxi" }},
		{"нет SMB", func(d *LanDevice) { d.SMB = false }},
	}
	for _, tc := range cases {
		d := &LanDevice{Key: "t-" + tc.name, IP: "192.168.0.50", New: true, SMB: true}
		tc.mut(d)
		a.mu.Lock()
		a.autoInstallLocked(c, d, map[string]bool{})
		n := len(a.installs)
		a.mu.Unlock()
		if n != 0 {
			t.Fatalf("%s: установка поставлена", tc.name)
		}
	}
	// адрес самого сервера Zentrix CSL
	a.mu.Lock()
	var self string
	for ip := range a.selfIPs() {
		self = ip
		break
	}
	a.mu.Unlock()
	if self != "" {
		d := &LanDevice{Key: "t-self", IP: self, New: true, SMB: true}
		a.mu.Lock()
		a.autoInstallLocked(c, d, map[string]bool{})
		n := len(a.installs)
		a.mu.Unlock()
		if n != 0 {
			t.Fatal("установка на сам сервер Zentrix CSL")
		}
	}
}

// Три неудачи подряд — сдаёмся (Done), устройство остаётся «новым» для
// ручной кнопки; причина уходит в журнал.
func TestAutoInstallGivesUp(t *testing.T) {
	a, dc := installSetup(t)
	autoEnable(a)
	c := a.findClient("c1")
	a.mu.Lock()
	// главный агент «ушёл с связи» — installMainLocked будет отвечать
	// «не на связи» на каждую попытку
	a.agents[dc.ID].LastSeen = time.Now().Add(-time.Hour)
	d := &LanDevice{Key: "t-giveup", IP: "192.168.0.60", New: true, SMB: true}
	for i := 0; i < autoMaxFails; i++ {
		// пауза между попытками соблюдаем вручную
		if t := a.autoTries[autoKey("c1", d.Key)]; t != nil {
			t.Last = time.Now().Add(-autoCooldown - time.Minute)
		}
		a.autoInstallLocked(c, d, map[string]bool{})
	}
	got := a.autoTries[autoKey("c1", d.Key)]
	a.mu.Unlock()
	if got == nil || !got.Done || got.N < autoMaxFails {
		t.Fatalf("попытки: %+v", got)
	}
	// после сдачи не пробуем снова
	a.mu.Lock()
	if t := a.autoTries[autoKey("c1", d.Key)]; t != nil {
		t.Last = time.Now().Add(-autoCooldown - time.Minute)
	}
	a.autoInstallLocked(c, d, map[string]bool{})
	n := a.autoTries[autoKey("c1", d.Key)].N
	a.mu.Unlock()
	if n != autoMaxFails {
		t.Fatalf("после сдачи попытка повторена: n=%d", n)
	}
	found := false
	a.mu.RLock()
	for _, e := range a.events {
		if strings.Contains(e.Title, "попытки прекращены") {
			found = true
		}
	}
	a.mu.RUnlock()
	if !found {
		t.Fatal("в журнале нет «попытки прекращены»")
	}
}

// Хук в mergeLanLocked: отчёт агента с новым устройством при включённом
// режиме сам ставит команду установки.
func TestAutoInstallOnReport(t *testing.T) {
	a, dc := installSetup(t)
	autoEnable(a)
	a.mu.Lock()
	a.lan["c1"].Scans = 5 // база уже есть — это не первое сканирование
	c := a.findClient("c1")
	r := relayReport("SRV-DC01", "mid-dc")
	r.LanDevices = []report.LanDevice{{IP: "192.168.0.77", Name: "NEW-PC", SMB: true}}
	a.mergeLanLocked(c, dc, r, time.Now())
	var d *LanDevice
	for _, x := range a.lan["c1"].Devices {
		if x.IP == "192.168.0.77" {
			d = x
		}
	}
	n := len(a.installs)
	a.mu.Unlock()
	if d == nil || !d.New {
		t.Fatalf("устройство не помечено новым: %+v", d)
	}
	if n != 1 {
		t.Fatalf("автоустановка не сработала из отчёта: installs=%d", n)
	}
	v := lanGet(t, a)
	if len(v.Installs) != 1 || !v.Installs[0].Auto {
		t.Fatalf("прогресс: %+v", v.Installs)
	}
}
