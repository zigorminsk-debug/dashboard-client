package agent

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Standby servers (failover). The main server gives the agent an ordered list
// of administrator workstations that can take over the role of the server
// (report.Reply.Failover) and asks it to check which of them it can reach
// (report.Reply.Candidates: the server ranks them by these results). When the
// main server does not answer several times in a row, the agent sends its
// reports to the first standby that accepts them; the standby uses the same
// TLS certificate, so the pinned fingerprint stays valid. While working with
// a standby, the agent tries the main server every few minutes and returns to
// it as soon as it answers (or when the standby says GoPrimary).

const (
	foSwitchAfter   = 3               // failed sends to the main server before switching
	foPrimaryRetry  = 5 * time.Minute // how often to try the main server while on a standby
	candCheckEvery  = 10 * time.Minute
	candDialTimeout = 6 * time.Second
)

type sendFunc func(base string, r *report.Report) (*report.Reply, error)

// failover chooses the server for every report.
type failover struct {
	active      string // "" = the main server, else the URL of the standby in use
	lastPrimary time.Time
	now         func() time.Time
}

// send delivers the report: to the main server or a standby. failures is the
// number of failed sends in a row before this one.
func (f *failover) send(send sendFunc, primary string, standbys []string, failures int, r *report.Report) (*report.Reply, error) {
	now := time.Now
	if f.now != nil {
		now = f.now
	}
	if f.active != "" && now().Sub(f.lastPrimary) >= foPrimaryRetry {
		f.lastPrimary = now()
		r.SentTo = ""
		if reply, err := send(primary, r); err == nil {
			log.Printf("Основной сервер снова доступен — отчёты отправляются на него (резерв %s больше не нужен)", f.active)
			f.active = ""
			return reply, nil
		}
	}
	target := primary
	if f.active != "" {
		target = f.active
	}
	r.SentTo = f.active
	reply, err := send(target, r)
	if err == nil {
		if reply.GoPrimary && f.active != "" {
			log.Printf("Резервный сервер %s вернул роль основному — следующий отчёт уйдёт на основной сервер", f.active)
			f.active, f.lastPrimary = "", time.Time{}
		}
		return reply, nil
	}
	// the current server does not answer: try the standby servers
	if (f.active == "" && failures+1 < foSwitchAfter) || len(standbys) == 0 {
		return nil, err
	}
	for _, u := range standbys {
		if u == f.active || u == "" {
			continue
		}
		r.SentTo = u
		if reply, e2 := send(u, r); e2 == nil {
			if f.active == "" {
				f.lastPrimary = now()
				log.Printf("Основной сервер не отвечает (%v) — отчёты отправляются на резервный сервер %s", err, u)
			} else {
				log.Printf("Резервный сервер %s не отвечает — переключение на %s", f.active, u)
			}
			f.active = u
			return reply, nil
		}
	}
	if f.active != "" {
		// the standby is gone: maybe the main server is back
		r.SentTo = ""
		if reply, e2 := send(primary, r); e2 == nil {
			log.Printf("Резервный сервер %s не отвечает, основной снова доступен", f.active)
			f.active = ""
			return reply, nil
		}
	}
	return nil, err
}

// candChecker checks the reachability of the standby candidates.
type candChecker struct {
	mu      sync.Mutex
	cands   []report.Candidate
	results map[string]report.CandResult
	next    time.Time
	busy    bool
	get     func(ctx context.Context, url string) error // tests
}

func newCandChecker() *candChecker {
	return &candChecker{results: map[string]report.CandResult{}}
}

func (c *candChecker) set(list []report.Candidate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := len(list) != len(c.cands)
	keep := map[string]bool{}
	for i, x := range list {
		keep[x.ID] = true
		if !changed && (c.cands[i].ID != x.ID || len(c.cands[i].URLs) != len(x.URLs) || (len(x.URLs) > 0 && c.cands[i].URLs[0] != x.URLs[0])) {
			changed = true
		}
	}
	for id := range c.results {
		if !keep[id] {
			delete(c.results, id)
		}
	}
	c.cands = list
	if changed {
		c.next = time.Time{} // new candidates: check them now
	}
}

// due starts a check in the background when it is time.
func (c *candChecker) due(cfg *Config) {
	c.mu.Lock()
	if c.busy || len(c.cands) == 0 || time.Now().Before(c.next) || cfg.Fingerprint == "" {
		c.mu.Unlock()
		return
	}
	c.busy, c.next = true, time.Now().Add(candCheckEvery)
	cands := append([]report.Candidate(nil), c.cands...)
	get := c.get
	c.mu.Unlock()
	if get == nil {
		cl := cfg.httpClient()
		cl.Timeout = candDialTimeout
		get = func(ctx context.Context, url string) error { return pingZentrix CSL(ctx, cl, url) }
	}
	go func() {
		res := checkCandidates(cands, get)
		c.mu.Lock()
		for _, r := range res {
			c.results[r.ID] = r
		}
		c.busy = false
		c.mu.Unlock()
	}()
}

func (c *candChecker) attach(r *report.Report) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range c.cands {
		if res, ok := c.results[x.ID]; ok {
			r.CandResults = append(r.CandResults, res)
		}
	}
}

func checkCandidates(cands []report.Candidate, get func(ctx context.Context, url string) error) []report.CandResult {
	out := make([]report.CandResult, len(cands))
	var wg sync.WaitGroup
	for i, c := range cands {
		wg.Add(1)
		go func(i int, c report.Candidate) {
			defer wg.Done()
			res := report.CandResult{ID: c.ID, At: time.Now().UTC()}
			for _, u := range c.URLs {
				ctx, cancel := context.WithTimeout(context.Background(), candDialTimeout)
				t0 := time.Now()
				err := get(ctx, u)
				cancel()
				if err == nil {
					res.OK, res.URL, res.Ms, res.Err = true, u, float64(time.Since(t0).Microseconds())/1000, ""
					break
				}
				res.Err = err.Error()
			}
			out[i] = res
		}(i, c)
	}
	wg.Wait()
	return out
}

// pingZentrix CSL checks that a Zentrix CSL workstation answers at the URL with
// the pinned certificate of the server.
func pingZentrix CSL(ctx context.Context, cl *http.Client, base string) error {
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/api/failover/ping", nil)
	if err != nil {
		return err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var p struct {
		Service string `json:"service"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != 200 || json.Unmarshal(b, &p) != nil || p.Service != "Zentrix CSL" {
		return &httpErr{resp.StatusCode}
	}
	return nil
}

type httpErr struct{ code int }

func (e *httpErr) Error() string { return "не Zentrix CSL (HTTP " + http.StatusText(e.code) + ")" }

func sameList(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
