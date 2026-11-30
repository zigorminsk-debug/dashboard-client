package admin

import (
	"strings"
	"testing"
)

// A client without hosts (only agents) is sent with "hosts": [] — the «Выгрузить
// хосты» dialog read c.hosts.length and did not open at all with null.
func TestStateClientWithoutHosts(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = append(a.data.Clients, &Client{ID: "c-agents", Name: "Только агенты"})
	a.mu.Unlock()
	rec := apiCall(t, routerHandler(a), "GET", "/api/state", nil, nil)
	if rec.Code != 200 {
		t.Fatalf("state: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	i := strings.Index(body, `"id":"c-agents"`)
	if i < 0 {
		t.Fatalf("no client in state: %s", body)
	}
	if strings.Contains(body, `"hosts":null`) {
		t.Fatalf("hosts must be [] not null: %s", body[i:])
	}
	if !strings.Contains(body[i:], `"hosts":[]`) {
		t.Fatalf("hosts: [] expected: %s", body[i:])
	}
}
