package admin

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

// 1.0.134: offset в apiIncidents — отчёт журнала выгружает весь журнал
// кусками (limit+offset), а не только первые 500 строк страницы.
func TestIncidentsOffset(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	// в проде инциденты лежат хронологически (новый — в конце среза),
	// apiIncidents идёт с конца: наружу — новые первыми
	for i := 4; i >= 0; i-- {
		a.incidents = append(a.incidents, &Incident{
			ID:    "i" + string(rune('0'+i)),
			Start: now.Add(-time.Duration(i) * time.Minute),
			Title: "t" + string(rune('0'+i)),
		})
	}
	fetch := func(q string) []map[string]any {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/incidents?"+q, nil)
		w := httptest.NewRecorder()
		a.apiIncidents(w, r)
		var out []map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("json (%s): %v; body=%.200s", q, err, w.Body.String())
		}
		return out
	}
	if all := fetch("limit=500"); len(all) != 5 {
		t.Fatalf("все: %d", len(all))
	}
	rest := fetch("limit=500&offset=3")
	if len(rest) != 2 {
		t.Fatalf("offset=3: %d", len(rest))
	}
	if rest[0]["title"] != "t3" || rest[1]["title"] != "t4" {
		t.Fatalf("порядок после offset: %v", rest)
	}
	if got := fetch("limit=2&offset=4"); len(got) != 1 || got[0]["title"] != "t4" {
		t.Fatalf("limit+offset: %v", got)
	}
	if got := fetch("limit=500&offset=99"); len(got) != 0 {
		t.Fatalf("offset за пределами: %d", len(got))
	}
}
