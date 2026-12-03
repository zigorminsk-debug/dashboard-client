package admin

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// Limits of an agent report (A-25). A report is read only after the key in
// the Authorization header is known; without a key only the host name is
// taken from the first megabyte, so that the rejected-reports list still
// shows which computer has a wrong key.
//
// The shape check stops "amplification" reports: a few kilobytes of gzip
// with millions of empty objects ("backups":[{},{},…]) used to cost the
// server gigabytes of memory while decoding.
const (
	agentBodyMax    = 10 << 20 // compressed request body
	agentJSONMax    = 50 << 20 // decompressed JSON
	agentMetaMax    = 1 << 20  // read without a valid key
	agentArrMax     = 20000    // elements in one array
	agentElemMax    = 200000   // objects and arrays in the whole report
	agentDepthMax   = 64
	errReportTooBig = "отчёт слишком большой"

	// request headers of the GUI, agent and workstation ports (A-25): the
	// default of net/http is 1 MB per connection
	maxHeaderBytes = 64 << 10
)

// agentKeyKnown reports whether key is the key of a client or the global key.
func (a *App) agentKeyKnown(key string) bool {
	if key == "" {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, c := range a.data.Clients {
		if keyEq(key, c.AgentKey) {
			return true
		}
	}
	return keyEq(key, a.data.Settings.AgentKey)
}

// agentBody returns the decompressed request body limited to max bytes.
func agentBody(r *http.Request, max int64) (io.Reader, func(), error) {
	var body io.Reader = io.LimitReader(r.Body, agentBodyMax)
	done := func() {}
	if r.Header.Get("Content-Encoding") == "gzip" {
		gz, err := gzip.NewReader(body)
		if err != nil {
			return nil, done, fmt.Errorf("bad gzip")
		}
		body, done = gz, func() { gz.Close() }
	}
	return io.LimitReader(body, max), done, nil
}

// readLimited reads all of rd and fails when it holds more than max bytes.
func readLimited(rd io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(rd, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New(errReportTooBig)
	}
	return b, nil
}

// peekReportMeta takes "hostname" and "agentVersion" of the top-level object
// without decoding the rest (streamed token by token).
func peekReportMeta(rd io.Reader) (host, ver string) {
	dec := json.NewDecoder(rd)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return
	}
	depth := 1
	expectKey := true
	for depth > 0 && (host == "" || ver == "") {
		t, err := dec.Token()
		if err != nil {
			return
		}
		switch v := t.(type) {
		case json.Delim:
			if v == '{' || v == '[' {
				depth++
			} else {
				depth--
			}
			if depth == 1 {
				expectKey = true
			}
			continue
		case string:
			if depth == 1 && expectKey {
				if v == "hostname" || v == "agentVersion" {
					var s string
					if dec.Decode(&s) != nil {
						return
					}
					if v == "hostname" {
						host = trimRunes(s, 100)
					} else {
						ver = trimRunes(s, 30)
					}
					continue // the value is consumed, a key follows
				}
				expectKey = false
				continue
			}
		}
		if depth == 1 {
			expectKey = true // a scalar value of a top-level key
		}
	}
	return
}
