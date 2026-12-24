package admin

// Шаблоны клиентов (templates.go, 1.0.255): обезличенная копия клиента —
// структура и политики переносятся, адреса, креды и секреты — нет.

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTemplateFromClient(t *testing.T) {
	c := &Client{
		ID: "c1", Name: "ООО «Ромашка»", LegalName: "ООО Ромашка", Address: "ул. Ленина 1",
		Priority: "vip", SLA: "2 часа", WorkHours: "пн-пт 9-18", Tags: "1С",
		Secrets: "пароль от ИБ", Instructions: "позвонить директору",
		AgentKey: "secret-key", ExternalIP: "1.2.3.4", Notes: "важно",
		WatchServices: "1C,SQL", ChecksOff: []string{"sec"}, SecOff: true,
		Contacts: []Contact{{Name: "Иван", Phone: "+375291112233"}},
		Hosts: []*Host{
			{ID: "h1", Name: "Роутер", Kind: "router", Conn: "direct", Address: "10.0.0.1", Login: "admin", Password: "pw1", Ping: true, Enabled: true, Critical: true},
			{ID: "h2", Name: "ESXi", Kind: "server", Conn: "agent", Address: "10.0.0.2", HW: true, HWKind: "esxi", HWPort: 443, Login: "root", Password: "pw2", Enabled: true, ParentID: "h1"},
		},
		Backups: []BackupRule{
			{Name: "Vinchin", Kind: "vinchin", Path: "https://localhost", User: "admin", Pass: "vinpw", APIKey: "03RU", AgentID: "a9", MaxAgeHours: 26},
		},
		Maintenance: []MaintWindow{{Days: []int{6}, From: "22:00", To: "23:00"}},
	}
	tpl := templateFromClient(c)
	b, _ := json.Marshal(tpl)
	s := string(b)
	for _, hidden := range []string{"pw1", "pw2", "vinpw", "03RU", "secret-key", "10.0.0.1", "10.0.0.2", "1.2.3.4", "пароль от ИБ", "Иван", "+375291112233", "a9"} {
		if strings.Contains(s, hidden) {
			t.Fatalf("индивидуальные данные утекли в шаблон: %q в %s", hidden, s)
		}
	}
	for _, want := range []string{`"priority":"vip"`, `"watchServices":"1C,SQL"`, `"hwKind":"esxi"`, `"kind":"vinchin"`, `"maxAgeHours":26`} {
		if !strings.Contains(s, want) {
			t.Fatalf("в шаблоне нет %q: %s", want, s)
		}
	}
	// структура узлов и связь с роутером сохранены
	if len(tpl.Hosts) != 2 || tpl.Hosts[1].ParentID != "h1" {
		t.Fatalf("узлы: %+v", tpl.Hosts)
	}
	// правило Vinchin без кредов не доставляется — панель напомнит при применении
	if tpl.Backups[0].Pass != "" || tpl.Backups[0].AgentID != "" {
		t.Fatalf("креды Vinchin в шаблоне: %+v", tpl.Backups[0])
	}
}

func TestClientTplsAPI(t *testing.T) {
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Ромашка", Priority: "vip", Hosts: []*Host{
		{ID: "h1", Name: "ESXi", Kind: "server", Conn: "agent", Address: "10.0.0.2", HW: true, HWKind: "esxi", Login: "root", Password: "pw", Enabled: true},
	}}
	a.data.Clients = append(a.data.Clients, c)

	// создание из клиента
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/clienttpls", strings.NewReader(`{"name":"Типовой офис","clientId":"c1"}`))
	a.apiClientTplSave(w, r)
	if w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	var saved struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil || saved.ID == "" {
		t.Fatalf("save resp: %s", w.Body.String())
	}
	if len(a.data.ClientTemplates) != 1 || a.data.ClientTemplates[0].Name != "Типовой офис" {
		t.Fatalf("шаблон не сохранён: %+v", a.data.ClientTemplates)
	}

	// список: данные без адресов и паролей
	w = httptest.NewRecorder()
	a.apiClientTpls(w, httptest.NewRequest("GET", "/api/clienttpls", nil))
	body := w.Body.String()
	for _, hidden := range []string{"10.0.0.2", `"pass"`, "pw"} {
		if strings.Contains(body, hidden) {
			t.Fatalf("секрет в списке шаблонов: %s", body)
		}
	}
	if !strings.Contains(body, `"hwKind":"esxi"`) || !strings.Contains(body, "Типовой офис") {
		t.Fatalf("список без структуры: %s", body)
	}

	// viewer не может создавать и удалять
	r = httptest.NewRequest("POST", "/api/clienttpls", strings.NewReader(`{"name":"x","clientId":"c1"}`))
	r.Header.Set("X-NM-Role", "view")
	w = httptest.NewRecorder()
	a.apiClientTplSave(w, r)
	if w.Code != 403 {
		t.Fatalf("viewer save: %d", w.Code)
	}
	// viewer не может удалять
	r2 := httptest.NewRequest("DELETE", "/api/clienttpls/"+saved.ID, nil)
	r2.Header.Set("X-NM-Role", "view")
	w = httptest.NewRecorder()
	a.apiClientTplDel(w, r2, saved.ID)
	if w.Code != 403 {
		t.Fatalf("viewer delete: %d", w.Code)
	}
	// удаление
	w = httptest.NewRecorder()
	a.apiClientTplDel(w, httptest.NewRequest("DELETE", "/api/clienttpls/"+saved.ID, nil), saved.ID)
	if w.Code != 200 || len(a.data.ClientTemplates) != 0 {
		t.Fatalf("delete: %d %+v", w.Code, a.data.ClientTemplates)
	}
	w = httptest.NewRecorder()
	a.apiClientTplDel(w, httptest.NewRequest("DELETE", "/api/clienttpls/"+saved.ID, nil), saved.ID)
	if w.Code != 404 {
		t.Fatalf("повторное удаление: %d", w.Code)
	}
}
