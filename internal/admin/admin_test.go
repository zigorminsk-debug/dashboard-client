package admin

import (
	"reflect"
	"testing"
)

func TestParsePorts(t *testing.T) {
	got := parsePorts("3389, 80;8291  0 99999 abc")
	if want := []int{3389, 80, 8291}; !reflect.DeepEqual(got, want) {
		t.Fatalf("parsePorts = %v, want %v", got, want)
	}
}

func TestMatchIgnored(t *testing.T) {
	list := "gupdate, clr_optimization*,RemoteRegistry"
	for name, want := range map[string]bool{
		"gupdate": true, "GUPDATE": true, "clr_optimization_v4.0": true,
		"remoteregistry": true, "MSSQLSERVER": false, "gupdatem": false,
	} {
		if got := matchIgnored(name, list); got != want {
			t.Errorf("matchIgnored(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestSustained(t *testing.T) {
	if !sustained([]float64{10, 95, 96, 97, 98, 99}, 90, 5) {
		t.Error("expected sustained")
	}
	if sustained([]float64{95, 96, 50, 98, 99}, 90, 5) {
		t.Error("expected not sustained")
	}
}

func TestHostRoutesDirect(t *testing.T) {
	rs, err := hostRoutes(&Host{Conn: "direct", Address: "10.0.0.1"})
	if err != nil || len(rs) != 1 || rs[0].via != "direct" {
		t.Fatalf("unexpected %v %v", rs, err)
	}
	if _, err := hostRoutes(&Host{Conn: "vpn", VPN: "radmin"}); err == nil {
		t.Fatal("VPN without IP must fail")
	}
}

func TestDataRoundTrip(t *testing.T) {
	dir := t.TempDir()
	d, err := loadData(dir)
	if err != nil {
		t.Fatal(err)
	}
	d.Clients = append(d.Clients, &Client{ID: "c1", Name: "Test", Secrets: "secret", Hosts: []*Host{{ID: "h1", Name: "srv", Password: "pw"}}})
	if err := saveData(dir, d); err != nil {
		t.Fatal(err)
	}
	d2, err := loadData(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Settings.GUIToken != d.Settings.GUIToken || d2.Clients[0].Secrets != "secret" || d2.Clients[0].Hosts[0].Password != "pw" {
		t.Fatalf("round trip mismatch: %+v", d2.Clients[0])
	}
}
