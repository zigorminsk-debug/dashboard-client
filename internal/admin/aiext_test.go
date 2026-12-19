package admin

// Ссылка панели для расширения Zentrix CSL ИИ (трей): адрес должен быть
// доступен с других компьютеров — PublicAddress из настроек, затем VPN
// (Radmin первым), затем LAN IPv4, и только потом адрес guiURL (127.0.0.1).

import (
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
)

func TestAIExtAddr(t *testing.T) {
	ra := []vpn.Adapter{{Kind: "radmin", IP: "94.180.x.x"}}
	wg := []vpn.Adapter{{Kind: "wireguard", IP: "10.6.0.1"}}
	lan := []string{"192.168.1.10", "172.16.0.5"}
	cases := []struct {
		pub        string
		vpns       []vpn.Adapter
		lan        []string
		host, want string
	}{
		{"white.example.com", ra, lan, "127.0.0.1", "white.example.com"}, // настройка — всегда первая
		{"", wg, lan, "127.0.0.1", "10.6.0.1"},                           // VPN дальше
		{"", append(wg, ra...), lan, "127.0.0.1", "94.180.x.x"},          // Radmin — первым среди VPN
		{"", nil, lan, "127.0.0.1", "192.168.1.10"},                      // LAN
		{"", nil, nil, "127.0.0.1", "127.0.0.1"},                         // запасной guiURL-хост
	}
	for i, c := range cases {
		if got := aiExtAddr(c.pub, c.vpns, c.lan, c.host); got != c.want {
			t.Errorf("case %d: %q, надо %q", i, got, c.want)
		}
	}
}

func TestAIExtURL(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.guiURL = "http://127.0.0.1:8080/?t=abc"
	a.data.Settings.GUIToken = "tok123"
	a.data.Settings.PublicAddress = "192.168.1.5"
	a.mu.Unlock()
	if got, want := a.aiExtURL(), "http://192.168.1.5:8080/?t=tok123"; got != want {
		t.Fatalf("aiExtURL: %q, надо %q", got, want)
	}
	// без PublicAddress — LAN-адрес из интерфейсов (в CI есть loopback хотя бы;
	// ссылка обязана собраться в любом случае)
	a.mu.Lock()
	a.data.Settings.PublicAddress = ""
	a.mu.Unlock()
	if got := a.aiExtURL(); got == "" || !strings.Contains(got, "?t=tok123") {
		t.Fatalf("aiExtURL без PublicAddress: %q", got)
	}
}

// TestAIExtLinksInState — ссылки с токеном для настроек расширения в /api/state
// (Настройки → «Программа» → копирование в один клик, в том числе с другого
// компьютера). «Только просмотр» токен панели не должен видеть.
func TestAIExtLinksInState(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.guiURL = "http://127.0.0.1:8080/?t=tok123"
	a.data.Settings.GUIToken = "tok123"
	a.data.Settings.PublicAddress = "192.168.1.5"
	a.mu.Unlock()

	full := a.stateJSONFor(false).(map[string]interface{})["ai"].(map[string]interface{})
	local, _ := full["localLink"].(string)
	ext, _ := full["extLink"].(string)
	if local != "http://127.0.0.1:8080/?t=tok123" {
		t.Fatalf("localLink = %q", local)
	}
	if ext != "http://192.168.1.5:8080/?t=tok123" {
		t.Fatalf("extLink = %q", ext)
	}
	view := a.stateJSONFor(true).(map[string]interface{})["ai"].(map[string]interface{})
	if _, ok := view["localLink"]; ok {
		t.Fatal("state для «только просмотр» не должен содержать localLink (токен панели)")
	}
	if _, ok := view["extLink"]; ok {
		t.Fatal("state для «только просмотр» не должен содержать extLink (токен панели)")
	}
}
