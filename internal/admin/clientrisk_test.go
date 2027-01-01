package admin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func riskApp(t *testing.T) *App {
	t.Helper()
	a := newTestApp(t)
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Тест", RustDeskOff: true,
		ChecksOff: []string{"load"}, IgnoreServices: "Spooler",
		Maintenance: []MaintWindow{{From: "02:00", To: "04:00"}},
		Hosts: []*Host{
			{ID: "h1", Name: "Шлюз", Kind: "router", Conn: "direct", Address: "10.0.0.1", Enabled: true, Agent: "a1"},
			{ID: "h2", Name: "NAS", Kind: "nas", Conn: "direct", Address: "10.0.0.2", Enabled: true},
		}})
	return a
}

func riskOf(t *testing.T, a *App, mutate func(c *Client)) []string {
	t.Helper()
	a.mu.RLock()
	b, _ := json.Marshal(a.findClient("c1"))
	a.mu.RUnlock()
	var c Client
	json.Unmarshal(b, &c)
	mutate(&c)
	b, _ = json.Marshal(&c)
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.clientRiskLocked(b)
}

func TestClientRisk(t *testing.T) {
	a := riskApp(t)
	// обычная правка — без подтверждения
	if r := riskOf(t, a, func(c *Client) {
		c.Contacts = []Contact{{Name: "Петров", Email: "p@x.by"}}
		c.WPIFolder = `D:\soft`
		c.Notes = "новая заметка"
		c.ChecksOff = []string{"load", "load"} // тот же список
		c.Maintenance = []MaintWindow{{From: "02:00", To: "04:00", Note: "бэкап"}}
		c.Hosts[1].Notes = "x"
	}); len(r) != 0 {
		t.Fatalf("обычная правка требует подтверждения: %v", r)
	}
	for name, tc := range map[string]struct {
		mut  func(c *Client)
		want string
	}{
		"secoff":   {func(c *Client) { c.SecOff = true }, "контроль безопасности"},
		"canary":   {func(c *Client) { c.SecCanaryOff = true }, "приманки"},
		"rustdesk": {func(c *Client) { c.RustDeskOff = false }, "RustDesk"},
		"checks":   {func(c *Client) { c.ChecksOff = append(c.ChecksOff, "disks") }, "отключены проверки: Место на дисках"},
		"svc":      {func(c *Client) { c.IgnoreServices = "Spooler, MSSQLSERVER" }, "MSSQLSERVER"},
		"maint":    {func(c *Client) { c.Maintenance = append(c.Maintenance, MaintWindow{From: "08:00", To: "20:00"}) }, "окно обслуживания 08:00–20:00"},
		"delhost":  {func(c *Client) { c.Hosts = c.Hosts[:1] }, "удалены узлы (1): «NAS»"},
		"offhost":  {func(c *Client) { c.Hosts[1].Enabled = false }, "выключен мониторинг узла «NAS»"},
		"agent":    {func(c *Client) { c.Hosts[0].Agent = "a2" }, "другой агент"},
		"cfgcmd": {func(c *Client) {
			c.Hosts[0].Cfg, c.Hosts[0].CfgType, c.Hosts[0].CfgCmd, c.Hosts[0].Login = true, "cmd", "export; rm -rf /", "admin"
		}, "команда SSH для узла «Шлюз»: export; rm -rf /"},
	} {
		r := riskOf(t, a, tc.mut)
		if len(r) != 1 || !strings.Contains(r[0], tc.want) {
			t.Errorf("%s: %v, want %q", name, r, tc.want)
		}
	}
	// новый клиент: RustDesk по умолчанию разрешён — это не изменение
	a.mu.RLock()
	r := a.clientRiskLocked([]byte(`{"name":"Новый"}`))
	r2 := a.clientRiskLocked([]byte(`не json`))
	a.mu.RUnlock()
	if len(r) != 0 || len(r2) != 0 {
		t.Fatalf("новый клиент / мусор: %v %v", r, r2)
	}
}

// Телефон: обычное сохранение карточки проходит сразу, опасное — только после
// «Разрешить», и разрешение нельзя использовать для другого запроса.
func TestClientSavePhoneApproval(t *testing.T) {
	a := approveApp(t)
	if w := approveCall(a, "POST", "clients", `{"id":"c1","name":"Тест","notes":"просто заметка"}`, ""); w.Code != 200 {
		t.Fatalf("обычное сохранение: %d %s", w.Code, w.Body.String())
	}
	body := `{"id":"c1","name":"Тест","secOff":true}`
	w := approveCall(a, "POST", "clients", body, "")
	if w.Code != 401 {
		t.Fatalf("опасное сохранение без телефона: %d %s", w.Code, w.Body.String())
	}
	id := approveID(t, w)
	a.mu.RLock()
	ap := a.approvals[id]
	a.mu.RUnlock()
	if ap == nil || !strings.Contains(ap.Detail, "выключен контроль безопасности") || !strings.Contains(ap.Detail, "«Тест»") {
		t.Fatalf("описание на телефоне: %+v", ap)
	}
	approveDecide(t, a, id, true)
	// подменить тело под тем же разрешением нельзя
	if w := approveCall(a, "POST", "clients", `{"id":"c1","name":"Тест","secOff":true,"secCanaryOff":true}`, id); w.Code != 403 {
		t.Fatalf("другое тело: %d", w.Code)
	}
	if w := approveCall(a, "POST", "clients", body, id); w.Code != 200 {
		t.Fatalf("после разрешения: %d %s", w.Code, w.Body.String())
	}
	a.mu.RLock()
	off := a.findClient("c1").SecOff
	a.mu.RUnlock()
	if !off {
		t.Fatal("не сохранилось")
	}
}

// Google Authenticator: код нужен только для опасного изменения карточки.
func TestClientSaveTotp(t *testing.T) {
	a := riskApp(t)
	a.data.Settings.TotpSecret = "JBSWY3DPEHPK3PXP"
	call := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/clients", bytes.NewBufferString(body))
		r.Header.Set("X-ZentrixCSL", "1")
		a.apiRouter(w, r)
		return w
	}
	if w := call(`{"id":"c1","name":"Тест","rustdeskOff":true,"checksOff":["load"],"ignoreServices":"Spooler","maintenance":[{"from":"02:00","to":"04:00"}],"hosts":[{"id":"h1","name":"Шлюз","kind":"router","conn":"direct","address":"10.0.0.1","enabled":true,"agent":"a1"},{"id":"h2","name":"NAS","kind":"nas","conn":"direct","address":"10.0.0.2","enabled":true}],"notes":"x"}`); w.Code != 200 {
		t.Fatalf("обычное сохранение: %d %s", w.Code, w.Body.String())
	}
	w := call(`{"id":"c1","name":"Тест","secOff":true,"rustdeskOff":true}`)
	if w.Code != 401 || !strings.Contains(w.Body.String(), `"totp":true`) {
		t.Fatalf("опасное без кода: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	a.totpUntil = time.Now().Add(time.Minute)
	a.mu.Unlock()
	if w := call(`{"id":"c1","name":"Тест","secOff":true,"rustdeskOff":true}`); w.Code != 200 {
		t.Fatalf("с кодом: %d %s", w.Code, w.Body.String())
	}
}

// Восстановление из резервной копии больше 4 МБ при включённом подтверждении:
// доходит до телефона, а не получает 413 (как было бы с пределом из PR #318).
func TestApproveLargeRestoreBody(t *testing.T) {
	a := approveApp(t)
	blob := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 6<<20))
	w := approveCall(a, "POST", "backups/restore", `{"data":"`+blob+`","password":"x"}`, "")
	if w.Code != 401 || !strings.Contains(w.Body.String(), `"approve"`) {
		t.Fatalf("большая копия: %d %.200s", w.Code, w.Body.String())
	}
}
