package admin

// Проверки безопасности 1.0.193: брендовая регрессия (заголовок канала ИИ),
// otpauth-ссылка, пароль Vinchin не уходит без хоста, целостность exe панели.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// старое расширение (до 1.0.192) шлёт X-NetMonitor — каналу ИИ это не 403
func TestAIPanelLegacyHeader(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/ai/clear", nil)
	r.Header.Set("X-NetMonitor", "1")
	if !aiPOSTOK(r) {
		t.Fatal("X-NetMonitor не принят")
	}
	r2 := httptest.NewRequest("POST", "/api/ai/clear", nil)
	if aiPOSTOK(r2) {
		t.Fatal("запрос без заголовка принят")
	}
	r3 := httptest.NewRequest("POST", "/api/ai/clear", nil)
	r3.Header.Set("X-ZentrixCSL", "1")
	if !aiPOSTOK(r3) {
		t.Fatal("новый заголовок перестал приниматься")
	}
}

func TestTotpURIEscaped(t *testing.T) {
	u := totpURI("ABC234")
	if !strings.HasPrefix(u, "otpauth://totp/Zentrix%20CSL?") {
		t.Fatalf("пробел не закодирован: %s", u)
	}
	if !strings.Contains(u, "issuer=Zentrix+CSL") && !strings.Contains(u, "issuer=Zentrix%20CSL") {
		t.Fatalf("issuer не закодирован: %s", u)
	}
	if !strings.Contains(u, "secret=ABC234") {
		t.Fatalf("secret потерян: %s", u)
	}
}

// правило Vinchin без «Сервер» не рассылает пароль консоли агентам
func TestVinchinTaskNeedsHost(t *testing.T) {
	c := &Client{ID: "c", Name: "Клиент", Backups: []BackupRule{
		{Name: "V", Kind: "vinchin", Path: "https://localhost", User: "admin", Pass: "pw1", MaxAgeHours: 26},
		{Name: "V2", Kind: "vinchin", Agent: "srv-vin", Path: "https://localhost", User: "admin", Pass: "pw2", MaxAgeHours: 26},
		{Name: "Папка", Path: `D:\B`, MaxAgeHours: 26},
	}}
	tasks := backupTasksFor(c, "srv-vin")
	if len(tasks) != 2 {
		t.Fatalf("задач %d, надо 2 (vinchin без хоста не уходит): %+v", len(tasks), tasks)
	}
	for _, tk := range tasks {
		if tk.Pass == "pw1" {
			t.Fatal("пароль правила без хоста ушёл агенту")
		}
	}
}

// файл панели, не совпадающий с релизом, — критическая тревога «panelhash»;
// совпадающий — тревоги нет (и прежняя закрывается)
func TestPanelIntegrity(t *testing.T) {
	a := newTestApp(t)
	ver := "1.0.193"
	old := version.Version
	version.Version = ver
	defer func() { version.Version = old }()

	sum := sha256.Sum256([]byte("official-panel-exe"))
	official := map[string]string{hex.EncodeToString(sum[:]): "ZentrixCSL-1.0.193.exe"}
	mismatch := strings.Repeat("ab", 32)

	oldSelf := panelHashSelf
	panelHashSelf = func() string { return mismatch }
	a.checkPanelIntegrity(ver, official)
	for _, al := range a.alerts {
		if al.Key == "panelhash" && al.Active && al.Severity == "critical" {
			panelHashSelf = func() string { return hex.EncodeToString(sum[:]) }
			a.checkPanelIntegrity(ver, official)
			if al.Active {
				t.Fatal("тревога не закрыта после исправления")
			}
			panelHashSelf = oldSelf
			return
		}
	}
	panelHashSelf = oldSelf
	t.Fatal("тревога «panelhash» не поднята при несовпадении файла")
}

func TestPanelIntegrityDevSkipped(t *testing.T) {
	a := newTestApp(t)
	if version.Version == "1.0.193" {
		t.Skip("тест рассчитан на dev-версию")
	}
	oldSelf := panelHashSelf
	panelHashSelf = func() string { return strings.Repeat("cd", 32) }
	defer func() { panelHashSelf = oldSelf }()
	a.checkPanelIntegrity("9.9.9", map[string]string{})
	for _, al := range a.alerts {
		if al.Key == "panelhash" && al.Active {
			t.Fatal("чужая версия не должна проверяться")
		}
	}
}

// агенту уходит подтверждение: задача Vinchin-правила с хостом содержит
// пароль (нужно для опроса консоли), поле Kind распознаётся агентом
func TestVinchinTaskFieldsSurvive(t *testing.T) {
	c := &Client{ID: "c", Backups: []BackupRule{{Name: "V", Kind: "vinchin", Agent: "srv-vin", Path: "https://localhost", User: "admin", Pass: "pw2", MaxAgeHours: 26}}}
	tasks := backupTasksFor(c, "srv-vin")
	if len(tasks) != 1 || tasks[0].Kind != "vinchin" || tasks[0].Pass != "pw2" || tasks[0].User != "admin" {
		t.Fatalf("поля Vinchin потерялись: %+v", tasks)
	}
}

// A rule edited from the agent page remains attached to that agent even when
// its display hostname is renamed or differs from the current report name.
func TestVinchinTaskMatchesStableAgentID(t *testing.T) {
	c := &Client{ID: "c", Backups: []BackupRule{{Name: "V", Kind: "vinchin", Agent: "old-name", AgentID: "agent-1", Path: "https://localhost", User: "admin", Pass: "pw", MaxAgeHours: 26}}}
	if got := backupTasksFor(c, "new-name", "agent-1"); len(got) != 1 || got[0].Kind != "vinchin" {
		t.Fatalf("правило по ID не выдано: %+v", got)
	}
	if got := backupTasksFor(c, "old-name", "agent-2"); len(got) != 0 {
		t.Fatalf("правило ушло не тому агенту: %+v", got)
	}
}
