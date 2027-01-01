package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func approveApp(t *testing.T) *App {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, &Client{ID: "c1", Name: "Тест"})
	a.data.Settings.Push.Approve = true
	a.data.Settings.Push.Devices = []PushDevice{{ID: "d1", Name: "Pixel"}}
	a.mu.Unlock()
	return a
}

func approveCall(a *App, method, path, body, approveID string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, "/api/"+path, bytes.NewBufferString(body))
	r.Header.Set("X-ZentrixCSL", "1")
	if approveID != "" {
		r.Header.Set("X-NM-Approve", approveID)
	}
	a.apiRouter(w, r)
	return w
}

func approveDecide(t *testing.T, a *App, id string, ok bool) {
	t.Helper()
	b, _ := json.Marshal(map[string]interface{}{"id": id, "ok": ok})
	w := httptest.NewRecorder()
	a.phoneDecide(w, httptest.NewRequest("POST", "/m/api/approve", bytes.NewReader(b)), "Pixel")
	if w.Code != 200 {
		t.Fatalf("decide: %d %s", w.Code, w.Body.String())
	}
}

func approveID(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var d struct {
		Approve string `json:"approve"`
		What    string `json:"what"`
	}
	if w.Code != 401 || json.Unmarshal(w.Body.Bytes(), &d) != nil || d.Approve == "" || d.What == "" {
		t.Fatalf("ожидался 401 approve: %d %s", w.Code, w.Body.String())
	}
	return d.Approve
}

func TestPhoneApproveFlow(t *testing.T) {
	a := approveApp(t)
	body := `{"minutes":60}`
	id := approveID(t, approveCall(a, "POST", "clients/c1/pause", body, ""))
	// панель ждёт решения
	w := approveCall(a, "GET", "approve/"+id, "", "")
	if !strings.Contains(w.Body.String(), `"state":"pending"`) {
		t.Fatalf("state: %s", w.Body.String())
	}
	// до решения повтор не выполняется
	if w = approveCall(a, "POST", "clients/c1/pause", body, id); w.Code != 401 {
		t.Fatalf("до решения: %d %s", w.Code, w.Body.String())
	}
	// телефон для этого запроса виден
	pb, _ := json.Marshal(a.approvalsPending())
	if !strings.Contains(string(pb), `"id":"`+id+`"`) {
		t.Fatalf("нет запроса на телефоне: %s", pb)
	}
	approveDecide(t, a, id, true)
	if w = approveCall(a, "GET", "approve/"+id, "", ""); !strings.Contains(w.Body.String(), `"state":"ok"`) {
		t.Fatalf("state ok: %s", w.Body.String())
	}
	// подменённое тело — отказ (разрешение только для того же запроса)
	if w = approveCall(a, "POST", "clients/c1/pause", `{"minutes":9999}`, id); w.Code != 403 {
		t.Fatalf("подмена: %d %s", w.Code, w.Body.String())
	}
	// тот же запрос — выполняется
	if w = approveCall(a, "POST", "clients/c1/pause", body, id); w.Code == 401 || w.Code == 403 {
		t.Fatalf("после разрешения: %d %s", w.Code, w.Body.String())
	}
	// одноразово
	if w = approveCall(a, "POST", "clients/c1/pause", body, id); w.Code != 403 {
		t.Fatalf("повторное использование: %d %s", w.Code, w.Body.String())
	}
}

func TestPhoneApproveDeny(t *testing.T) {
	a := approveApp(t)
	id := approveID(t, approveCall(a, "POST", "clients/c1/regenkey", `{}`, ""))
	approveDecide(t, a, id, false)
	if w := approveCall(a, "GET", "approve/"+id, "", ""); !strings.Contains(w.Body.String(), `"state":"deny"`) {
		t.Fatalf("state deny: %s", w.Body.String())
	}
	if w := approveCall(a, "POST", "clients/c1/regenkey", `{}`, id); w.Code != 403 {
		t.Fatalf("после запрета: %d %s", w.Code, w.Body.String())
	}
	// решённый запрос второй раз не решается
	b, _ := json.Marshal(map[string]interface{}{"id": id, "ok": true})
	w := httptest.NewRecorder()
	a.phoneDecide(w, httptest.NewRequest("POST", "/m/api/approve", bytes.NewReader(b)), "Pixel")
	if w.Code != 404 {
		t.Fatalf("повторное решение: %d", w.Code)
	}
}

func TestPhoneApproveWhat(t *testing.T) {
	a := approveApp(t)
	cases := []struct {
		m, p, body string
		need       bool
	}{
		{"GET", "settings", "", false},
		{"POST", "settings", `{}`, true},
		{"POST", "agents/x/command", `{"action":"refresh"}`, false},
		{"POST", "agents/x/command", `{"action":"script","arg":"Get-Process"}`, true},
		{"POST", "backups/restore", `{"preview":true}`, false},
		{"POST", "backups/restore", `{}`, true},
		{"POST", "transfer/import", `{"preview":true}`, false},
		{"POST", "transfer/import", `{}`, true},
		{"POST", "push/approve", `{"on":true}`, false},
		{"POST", "push/approve", `{"on":false}`, true},
		{"POST", "security/totp", `{"code":"123456"}`, false},
		{"POST", "security/totp", `{"action":"disable","code":"123456"}`, true},
		{"POST", "push/pair", `{}`, true},
		{"POST", "lan/c1/install", `{}`, true},
		{"DELETE", "clients/c1", ``, true},
		// карточка клиента: только опасные изменения (clientrisk.go)
		{"POST", "clients", `{"name":"Новый клиент"}`, false},
		{"POST", "clients", `{"id":"c1","name":"Тест","contacts":[{"name":"Иванов"}]}`, false},
		{"POST", "clients", `{"id":"c1","name":"Тест","secOff":true}`, true},
		{"POST", "clients", `{"name":"Новый","secCanaryOff":true}`, true},
		{"POST", "router/r1/resetkey", `{}`, true},
		{"POST", "agents/a1/assign", `{"clientId":"c1"}`, true},
		{"POST", "hosts/h1/agent", `{"agentId":"a1"}`, true},
		{"POST", "security/filters", `{}`, true},
		{"DELETE", "security/filters/f1", `{}`, true},
		{"POST", "agents/a1/seclog-days", `{"days":30}`, true},

		{"POST", "alerts/ack", `{}`, false},
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, c := range cases {
		what, _, need := a.phoneApproveWhatLocked(c.p, c.m, []byte(c.body))
		if need != c.need || need && what == "" {
			t.Errorf("%s %s %s: need=%v what=%q", c.m, c.p, c.body, need, what)
		}
	}
}

func TestPhoneApproveHashBindsQuery(t *testing.T) {
	body := []byte(`{"minutes":60}`)
	a := approveHash("POST", "clients/c1/pause", "mode=one", body)
	b := approveHash("POST", "clients/c1/pause", "mode=two", body)
	if a == b {
		t.Fatal("phone approval hash does not include query parameters")
	}
}

func TestPhoneApproveRejectsOversizedBody(t *testing.T) {
	a := approveApp(t)
	body := strings.Repeat("x", approveBodyMax+1)
	w := approveCall(a, "POST", "clients", body, "")
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body: %d %s", w.Code, w.Body.String())
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if len(a.approvals) != 0 {
		t.Fatalf("oversized request created approval: %d", len(a.approvals))
	}
}

func TestPhoneApproveOffAndNoPhone(t *testing.T) {
	a := approveApp(t)
	// без телефонов — понятный отказ, а не вечное ожидание
	a.mu.Lock()
	a.data.Settings.Push.Devices = nil
	a.mu.Unlock()
	if w := approveCall(a, "POST", "clients/c1/regenkey", `{}`, ""); w.Code != 403 || !strings.Contains(w.Body.String(), "approve") {
		t.Fatalf("без телефона: %d %s", w.Code, w.Body.String())
	}
	// защита выключена — как раньше
	a.mu.Lock()
	a.data.Settings.Push.Approve = false
	a.mu.Unlock()
	if w := approveCall(a, "POST", "clients/c1/regenkey", `{}`, ""); w.Code == 401 || w.Code == 403 {
		t.Fatalf("защита выключена: %d %s", w.Code, w.Body.String())
	}
}

// Секреты в файле данных — под DPAPI (keystore.go); старый файл с открытыми
// значениями читается; пароль Ideco переживает перезапуск.
func TestKeystoreRoundtrip(t *testing.T) {
	dir := t.TempDir()
	d, err := loadData(dir)
	if err != nil {
		t.Fatal(err)
	}
	d.Settings.TelegramToken = "tg-secret-123"
	d.Settings.MailPass = "mail-pass-456"
	d.Settings.TotpSecret = "TOTPSECRET"
	d.Settings.IdecoPass = "ideco-789"
	c := &Client{ID: "c1", Name: "Тест", AgentKey: "client-key", Backups: []BackupRule{{Name: "V", Kind: "vinchin", Pass: "vin-pass", APIKey: "vin-api"}}}
	d.Clients = []*Client{c}
	if err := saveData(dir, d); err != nil {
		t.Fatal(err)
	}
	// в памяти — открыто (копия для записи не тронула общий срез Backups)
	if c.Backups[0].Pass != "vin-pass" || c.Backups[0].PassEnc != "" || d.Settings.TelegramTokenEnc != "" {
		t.Fatalf("память изменена: %+v", c.Backups[0])
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "data.json"))
	var f struct {
		Settings map[string]interface{} `json:"settings"`
		Clients  []map[string]interface{} `json:"clients"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"telegramToken", "mailPass", "totpSecret", "guiToken", "agentKey"} {
		if v, _ := f.Settings[k].(string); v != "" {
			t.Errorf("%s открытым текстом в файле", k)
		}
		if v, _ := f.Settings[k+"Enc"].(string); v == "" {
			t.Errorf("%sEnc пуст", k)
		}
	}
	if v, _ := f.Clients[0]["agentKey"].(string); v != "" {
		t.Error("ключ клиента открытым текстом")
	}
	d2, err := loadData(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := d2.Settings
	if s.TelegramToken != "tg-secret-123" || s.MailPass != "mail-pass-456" || s.TotpSecret != "TOTPSECRET" || s.IdecoPass != "ideco-789" || s.GUIToken != d.Settings.GUIToken || s.AgentKey != d.Settings.AgentKey {
		t.Fatalf("после загрузки: %+v", s)
	}
	c2 := d2.Clients[0]
	if c2.AgentKey != "client-key" || c2.Backups[0].Pass != "vin-pass" || c2.Backups[0].APIKey != "vin-api" || c2.AgentKeyEnc != "" {
		t.Fatalf("клиент после загрузки: %+v", c2)
	}
	// старый файл: открытый текст читается как есть
	old := `{"version":2,"settings":{"guiPort":8765,"guiToken":"old-gui","telegramToken":"old-tg"},"clients":[{"id":"c1","name":"x","agentKey":"old-key"}]}`
	os.WriteFile(filepath.Join(dir, "data.json"), []byte(old), 0600)
	d3, err := loadData(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d3.Settings.GUIToken != "old-gui" || d3.Settings.TelegramToken != "old-tg" || d3.Clients[0].AgentKey != "old-key" {
		t.Fatalf("старый файл: %+v", d3.Settings)
	}
}

func TestAgentKeyPEMSealed(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := loadOrCreateCert(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, agentKeyFile)); err == nil {
		t.Fatal("agent-key.pem остался открытым файлом")
	}
	_, fp1, err := loadOrCreateCert(dir)
	if err != nil {
		t.Fatal(err)
	}
	// старый открытый файл (перенос, прежняя версия) подхватывается и шифруется
	k, err := readAgentKeyPEM(dir)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, agentKeyFileEnc))
	os.WriteFile(filepath.Join(dir, agentKeyFile), k, 0600)
	_, fp2, err := loadOrCreateCert(dir)
	if err != nil || fp1 != fp2 {
		t.Fatalf("сертификат сменился: %v %s %s", err, fp1, fp2)
	}
	if _, err := os.Stat(filepath.Join(dir, agentKeyFile)); err == nil {
		t.Fatal("открытый ключ не зашифрован")
	}
}
