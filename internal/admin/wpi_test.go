package admin

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// WPI (1.0.172): список папки у главного агента и очередь установки на
// выбранные компьютеры. Спека собирается сервер-сайд из кэша списка.

func wpiFixture(t *testing.T, mainVer, targetVer string) (*App, *Client, *AgentRec, *AgentRec) {
	t.Helper()
	a := newTestApp(t)
	c := &Client{ID: "c1", Name: "Техноград", WPIFolder: `D:\WPI`}
	a.data.Clients = []*Client{c}
	main := &AgentRec{
		ID: "ag-main", ClientID: "c1", Hostname: "SRV-IMG",
		RelayPort: 8644, RemoteAddr: "10.0.0.5", LastSeen: time.Now(),
		Report: &report.Report{
			AgentVersion: mainVer, CommandsEnabled: true,
			Relay: &report.RelayState{Port: 8644, Listening: true, Fingerprint: strings.Repeat("ab", 32)},
		},
	}
	target := &AgentRec{
		ID: "ag-pc", ClientID: "c1", Hostname: "PC-USER", LastSeen: time.Now(),
		Report: &report.Report{AgentVersion: targetVer, CommandsEnabled: true},
	}
	a.agents = map[string]*AgentRec{"ag-main": main, "ag-pc": target}
	return a, c, main, target
}

const wpiListOut = `{"folder":"D:\\WPI","programs":[{"file":"app.exe","name":"Приложение","size":10,"sha256":"` + `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","args":["/S"],"success":[0],"detect":"Приложение"}],"notes":["в wpi.json нет тихих аргументов для tool.exe"]}`

func wpiSeedCache(t *testing.T, a *App) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.wpiStoreLocked("c1", wpiListOut, true)
}

func TestWPIRefreshQueuesList(t *testing.T) {
	a, c, _, _ := wpiFixture(t, "1.0.172", "1.0.172")

	// список уходит главному агенту папкой из настроек клиента
	w := apiAs(a, "", "POST", "clients/c1/wpi/refresh", nil)
	if w.Code != 200 {
		t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	if len(a.commands) != 1 || a.commands[0].Action != "wpi-list" || a.commands[0].Arg != `D:\WPI` {
		t.Fatalf("команды: %+v", a.commands)
	}
	a.mu.Unlock()

	// без папки — отказ
	c.WPIFolder = ""
	w = apiAs(a, "", "POST", "clients/c1/wpi/refresh", nil)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "папку") {
		t.Fatalf("без папки: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	if len(a.commands) != 1 {
		t.Fatal("команда ушла без папки")
	}
	a.mu.Unlock()
}

func TestWPIRefreshNeedsNewMain(t *testing.T) {
	// старый главный агент — отказ с версией
	a, _, _, _ := wpiFixture(t, "1.0.171", "1.0.172")
	w := apiAs(a, "", "POST", "clients/c1/wpi/refresh", nil)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "1.0.172") {
		t.Fatalf("старый главный: %d %s", w.Code, w.Body.String())
	}

	// порт не открыт — отказ с подсказкой
	a2, _, main, _ := wpiFixture(t, "1.0.172", "1.0.172")
	main.RelayPort = 0
	w = apiAs(a2, "", "POST", "clients/c1/wpi/refresh", nil)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "порт") {
		t.Fatalf("без порта: %d %s", w.Code, w.Body.String())
	}
}

func TestWPIListArgForcedFromSettings(t *testing.T) {
	a, c, _, _ := wpiFixture(t, "1.0.172", "1.0.172")
	// аргумент из запроса игнорируется — папка только из настроек клиента
	w := apiAs(a, "", "POST", "agents/ag-main/command", map[string]string{"action": "wpi-list", "arg": `C:\evil`})
	if w.Code != 200 {
		t.Fatalf("command: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	got := a.commands[0].Arg
	a.mu.Unlock()
	if got != `D:\WPI` {
		t.Fatalf("arg: %q", got)
	}
	// view не ставит программы и не сканирует папку
	if w := apiAs(a, "view", "POST", "agents/ag-main/command", map[string]string{"action": "wpi-list", "arg": ""}); w.Code != 403 {
		t.Fatalf("view wpi-list: %d", w.Code)
	}
	if w := apiAs(a, "view", "POST", "clients/c1/wpi/install", map[string]interface{}{}); w.Code != 403 {
		t.Fatalf("view install: %d", w.Code)
	}
	if w := apiAs(a, "view", "POST", "clients/c1/wpi/refresh", nil); w.Code != 403 {
		t.Fatalf("view refresh: %d", w.Code)
	}
	// без папки в настройках — 400, а не пустая команда
	c.WPIFolder = ""
	w = apiAs(a, "", "POST", "agents/ag-main/command", map[string]string{"action": "wpi-list", "arg": `C:\evil`})
	if w.Code != 400 {
		t.Fatalf("без папки: %d %s", w.Code, w.Body.String())
	}
}

func TestWPIInstallQueuesSpec(t *testing.T) {
	a, _, _, target := wpiFixture(t, "1.0.172", "1.0.172")
	wpiSeedCache(t, a)

	// цель НЕ за главным (RelayID пуст) — прямой URL на его реле + пин
	w := apiAs(a, "", "POST", "clients/c1/wpi/install", map[string]interface{}{
		"files": []string{"app.exe"}, "agents": []string{"ag-pc"},
	})
	if w.Code != 200 {
		t.Fatalf("install: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Queued  []string `json:"queued"`
		Skipped []struct {
			Host string `json:"host"`
			Why  string `json:"why"`
		} `json:"skipped"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || len(resp.Queued) != 1 || resp.Queued[0] != "PC-USER" {
		t.Fatalf("resp: %s (%v)", w.Body.String(), err)
	}
	a.mu.Lock()
	arg := a.commands[0].Arg
	a.mu.Unlock()
	var spec struct {
		Programs []wpiSpec `json:"programs"`
	}
	if err := json.Unmarshal([]byte(arg), &spec); err != nil || len(spec.Programs) != 1 {
		t.Fatalf("spec: %s (%v)", arg, err)
	}
	sp := spec.Programs[0]
	if sp.ViaServer || sp.URL != "https://10.0.0.5:8644/api/v1/wpi/file/app.exe" || sp.FP != strings.Repeat("ab", 32) {
		t.Fatalf("url/via: %+v", sp)
	}
	if sp.SHA256 == "" || len(sp.Args) != 1 || sp.Detect != "Приложение" || sp.Name != "Приложение" {
		t.Fatalf("спека не из кэша: %+v", sp)
	}

	// цель ЗА главным — viaServer: возьмёт свой cfg.Server (это и есть главный)
	target.RelayID = "ag-main"
	a.mu.Lock()
	a.commands = nil
	target.Commands = nil
	a.mu.Unlock()
	w = apiAs(a, "", "POST", "clients/c1/wpi/install", map[string]interface{}{
		"files": []string{"app.exe"}, "agents": []string{"ag-pc"},
	})
	if w.Code != 200 {
		t.Fatalf("install via: %d %s", w.Code, w.Body.String())
	}
	a.mu.Lock()
	arg = a.commands[0].Arg
	a.mu.Unlock()
	// в новый объект: Unmarshal не чистит omitempty-поля в существующем
	var spec2 struct {
		Programs []wpiSpec `json:"programs"`
	}
	if err := json.Unmarshal([]byte(arg), &spec2); err != nil {
		t.Fatalf("spec via: %s", arg)
	}
	if len(spec2.Programs) != 1 || !spec2.Programs[0].ViaServer || spec2.Programs[0].URL != "" {
		t.Fatalf("viaServer: %+v", spec2.Programs)
	}
}

func TestWPIInstallGates(t *testing.T) {
	a, _, _, target := wpiFixture(t, "1.0.172", "1.0.171")
	wpiSeedCache(t, a)

	// старый агент — пропуск с объяснением, не команда
	w := apiAs(a, "", "POST", "clients/c1/wpi/install", map[string]interface{}{
		"files": []string{"app.exe"}, "agents": []string{"ag-pc"},
	})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "1.0.172") {
		t.Fatalf("старый агент: %d %s", w.Code, w.Body.String())
	}
	target.Report.AgentVersion = "1.0.172"

	// файла нет в кэше — отказ (список мог измениться)
	w = apiAs(a, "", "POST", "clients/c1/wpi/install", map[string]interface{}{
		"files": []string{"нет.exe"}, "agents": []string{"ag-pc"},
	})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "нет в списке") {
		t.Fatalf("чужой файл: %d %s", w.Code, w.Body.String())
	}

	// пустой кэш — «обновите список»
	a.mu.Lock()
	delete(a.wpi, "c1")
	a.mu.Unlock()
	w = apiAs(a, "", "POST", "clients/c1/wpi/install", map[string]interface{}{
		"files": []string{"app.exe"}, "agents": []string{"ag-pc"},
	})
	if w.Code != 400 || !strings.Contains(w.Body.String(), "Обновить список") {
		t.Fatalf("пустой кэш: %d %s", w.Code, w.Body.String())
	}
}

func TestWPIGetCacheAndTotPath(t *testing.T) {
	a, _, _, _ := wpiFixture(t, "1.0.172", "1.0.172")
	wpiSeedCache(t, a)
	w := apiAs(a, "", "GET", "clients/c1/wpi", nil)
	if w.Code != 200 {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	var v map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v["folder"] != `D:\WPI` || v["main"] != "SRV-IMG" || v["mainId"] != "ag-main" {
		t.Fatalf("get: %s", w.Body.String())
	}
	if progs, ok := v["programs"].([]interface{}); !ok || len(progs) != 1 {
		t.Fatalf("программы: %s", w.Body.String())
	}

	// установка — опасная операция: TOTP-путь (totp.go)
	if !totpPath("clients/c1/wpi/install") {
		t.Fatal("install не под TOTP")
	}
	if totpPath("clients/c1/wpi") || totpPath("clients/c1/wpi/refresh") {
		t.Fatal("GET и refresh не должны требовать TOTP")
	}
	// обе команды — только из списка разрешённых
	if _, ok := allowedCommands["wpi-list"]; !ok {
		t.Fatal("wpi-list не в allowedCommands")
	}
	if _, ok := allowedCommands["sw-install"]; !ok {
		t.Fatal("sw-install не в allowedCommands")
	}
}

func TestWPIInstallArgValidation(t *testing.T) {
	if err := wpiCheckInstallArg(`{"programs":[]}`); err == nil {
		t.Fatal("пустая очередь")
	}
	if err := wpiCheckInstallArg(`{"programs":[{"file":"../x.exe","sha256":"` + strings.Repeat("a", 64) + `","viaServer":true}]}`); err == nil {
		t.Fatal("выход из папки")
	}
	if err := wpiCheckInstallArg(`{"programs":[{"file":"x.exe","sha256":"короткий","viaServer":true}]}`); err == nil {
		t.Fatal("без контрольной суммы")
	}
	if err := wpiCheckInstallArg(`{"programs":[{"file":"x.exe","sha256":"` + strings.Repeat("a", 64) + `"}]}`); err == nil {
		t.Fatal("без ссылки и без viaServer")
	}
	ok := `{"programs":[{"file":"x.exe","sha256":"` + strings.Repeat("a", 64) + `","viaServer":true,"args":["/S"],"success":[0]}]}`
	if err := wpiCheckInstallArg(ok); err != nil {
		t.Fatalf("валидная спека: %v", err)
	}
}
