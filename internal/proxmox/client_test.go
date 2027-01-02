package proxmox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCollectReadOnlyAndAuth(t *testing.T) {
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "PVEAPIToken=user@pam!monitor=secret") {
			t.Errorf("missing token auth")
		}
		var data any
		switch r.URL.Path {
		case "/api2/json/version":
			data = map[string]any{"version": "8.3", "release": "8.3-1"}
		case "/api2/json/cluster/status":
			data = []any{map[string]any{"name": "lab", "type": "cluster", "quorate": 1}}
		case "/api2/json/nodes":
			data = []any{map[string]any{"node": "pve1", "status": "online", "cpu": 0.2, "maxcpu": 8}}
		case "/api2/json/cluster/resources":
			data = []any{map[string]any{"id": "qemu/100", "type": "qemu", "node": "pve1", "vmid": 100, "name": "test", "status": "running"}}
		case "/api2/json/nodes/pve1/status":
			data = map[string]any{"cpu": 0.2}
		case "/api2/json/nodes/pve1/storage":
			data = []any{map[string]any{"storage": "local-lvm", "type": "lvmthin", "used": 10, "total": 100}}
		case "/api2/json/nodes/pve1/tasks":
			data = []any{}
		default:
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, TokenID: "user@pam!monitor", Secret: "secret", HTTP: srv.Client()}
	s, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Version.Version != "8.3" || len(s.Nodes) != 1 || len(s.Resources) != 1 || s.Resources[0].VMID != 100 {
		t.Fatalf("incomplete snapshot: %+v", s)
	}
	for _, m := range methods {
		if m != http.MethodGet {
			t.Fatalf("non-read-only request: %s", m)
		}
	}
}

func TestCollectRequiresCredentials(t *testing.T) {
	_, err := (&Client{}).Collect(context.Background())
	if err == nil {
		t.Fatal("expected credentials error")
	}
}
