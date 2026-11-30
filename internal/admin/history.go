package admin

import (
	"bytes"
	"compress/gzip"
	"encoding/gob"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// History is a persistent round-robin time-series store with three
// resolutions: 5 minutes (2 days), 1 hour (40 days) and 1 day (2 years).
// It keeps sum/count/max per bucket so averages (uptime %, CPU) stay exact
// after aggregation.
type History struct {
	mu     sync.Mutex
	Series map[string]*Series
	dirty  bool
}

// HPoint is one aggregated bucket.
type HPoint struct {
	T   int64 // bucket start, unix seconds
	S   float64
	N   int32
	Max float32
	L   float32 // last value in the bucket
}

// Avg returns the bucket average.
func (p HPoint) Avg() float64 {
	if p.N == 0 {
		return 0
	}
	return p.S / float64(p.N)
}

// Series holds the buckets of all resolutions.
type Series struct {
	R    [3][]HPoint
	Last time.Time
}

var histRes = [3]struct {
	step int64
	keep int
}{
	{300, 576},   // 5 min × 2 days
	{3600, 960},  // 1 hour × 40 days
	{86400, 730}, // 1 day × 2 years
}

// tzOffset aligns daily buckets to local midnight.
func tzOffset(t time.Time) int64 {
	_, off := t.Zone()
	return int64(off)
}

func bucketStart(t time.Time, step int64) int64 {
	u := t.Unix()
	if step >= 86400 {
		off := tzOffset(t)
		return (u+off)/step*step - off
	}
	return u / step * step
}

func newHistory() *History { return &History{Series: map[string]*Series{}} }

// Add records a value.
func (h *History) Add(key string, t time.Time, v float64) {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.Series[key]
	if s == nil {
		s = &Series{}
		h.Series[key] = s
	}
	s.Last = t
	for i, r := range histRes {
		b := bucketStart(t, r.step)
		pts := s.R[i]
		if n := len(pts); n > 0 && pts[n-1].T == b {
			p := &pts[n-1]
			p.S += v
			p.N++
			if float32(v) > p.Max {
				p.Max = float32(v)
			}
			p.L = float32(v)
			continue
		} else if n > 0 && pts[n-1].T > b {
			continue // clock went back; ignore
		}
		pts = append(pts, HPoint{T: b, S: v, N: 1, Max: float32(v), L: float32(v)})
		if len(pts) > r.keep {
			pts = append([]HPoint(nil), pts[len(pts)-r.keep:]...)
		}
		s.R[i] = pts
	}
	h.dirty = true
}

// HView is a point returned to the UI.
type HView struct {
	T   int64   `json:"t"`
	Avg float64 `json:"v"`
	Max float64 `json:"max"`
	N   int32   `json:"n"`
}

// resolutionFor picks the finest resolution covering the period.
func resolutionFor(d time.Duration) int {
	switch {
	case d <= 48*time.Hour:
		return 0
	case d <= 40*24*time.Hour:
		return 1
	}
	return 2
}

// Query returns the points of a series in [from, to).
func (h *History) Query(key string, from, to time.Time) []HView {
	return h.QueryRes(key, from, to, resolutionFor(to.Sub(from)))
}

// QueryRes returns the points of a series at the given resolution.
func (h *History) QueryRes(key string, from, to time.Time, res int) []HView {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []HView{}
	s := h.Series[key]
	if s == nil {
		return out
	}
	fu, tu := from.Unix()-histRes[res].step, to.Unix()
	for _, p := range s.R[res] {
		if p.T >= fu && p.T < tu {
			// 4 decimals: the averages are used in calculations (availability
			// 0.9839 must not become 0.98 — that is −0.4% for a whole hour)
			out = append(out, HView{T: p.T, Avg: round4(p.Avg()), Max: round4(float64(p.Max)), N: p.N})
		}
	}
	return out
}

// Ratio returns sum/count over a period (e.g. uptime fraction) using the
// coarsest resolution that still covers the period start.
func (h *History) Ratio(key string, from, to time.Time) (float64, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.Series[key]
	if s == nil {
		return 0, 0
	}
	// prefer hourly data if it reaches back far enough, else daily
	res := 2
	if pts := s.R[1]; len(pts) > 0 && pts[0].T <= from.Unix() {
		res = 1
	} else if pts := s.R[0]; len(pts) > 0 && pts[0].T <= from.Unix() {
		res = 0
	}
	var sum float64
	var n int
	for _, p := range s.R[res] {
		if p.T >= from.Unix() && p.T < to.Unix() {
			sum += p.S
			n += int(p.N)
		}
	}
	if n == 0 {
		return 0, 0
	}
	return sum / float64(n), n
}

// Delete removes series whose key starts with prefix.
func (h *History) Delete(prefix string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k := range h.Series {
		if strings.HasPrefix(k, prefix) {
			delete(h.Series, k)
			h.dirty = true
		}
	}
}

// Keys returns series keys with the prefix.
func (h *History) Keys(prefix string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for k := range h.Series {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Prune drops series not updated for a long time (deleted hosts/agents).
func (h *History) Prune(maxAge time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, s := range h.Series {
		if time.Since(s.Last) > maxAge {
			delete(h.Series, k)
			h.dirty = true
		}
	}
}

func loadHistory(path string) *History {
	h := newHistory()
	f, err := os.Open(path)
	if err != nil {
		return h
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return h
	}
	var m map[string]*Series
	if gob.NewDecoder(zr).Decode(&m) == nil && m != nil {
		h.Series = m
	}
	return h
}

// Save writes the store if it changed.
func (h *History) Save(path string) error {
	h.mu.Lock()
	if !h.dirty {
		h.mu.Unlock()
		return nil
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	err := gob.NewEncoder(zw).Encode(h.Series)
	zw.Close()
	if err == nil {
		h.dirty = false
	}
	h.mu.Unlock()
	if err != nil {
		return err
	}
	return writeFileAtomic(path, buf.Bytes())
}

func (a *App) historyPath() string { return filepath.Join(a.dir, "history.bin") }

// ---------------------------------------------------------------- forecast

// Forecast estimates when a growing value reaches the limit using a least
// squares fit over the points. It returns the time remaining (or -1 when
// the value is not growing) and the growth per day.
func Forecast(pts []HView, current, limit float64, now time.Time) (time.Duration, float64) {
	if len(pts) < 6 {
		return -1, 0
	}
	span := pts[len(pts)-1].T - pts[0].T
	if span < 2*86400 {
		return -1, 0 // need at least two days of data
	}
	var sx, sy, sxx, sxy float64
	t0 := float64(pts[0].T)
	for _, p := range pts {
		x := (float64(p.T) - t0) / 86400
		sx += x
		sy += p.Avg
		sxx += x * x
		sxy += x * p.Avg
	}
	n := float64(len(pts))
	den := n*sxx - sx*sx
	if den == 0 {
		return -1, 0
	}
	slope := (n*sxy - sx*sy) / den // units per day
	if slope <= 1e-9 || current >= limit {
		if current >= limit {
			return 0, slope
		}
		return -1, slope
	}
	days := (limit - current) / slope
	if days > 3650 {
		return -1, slope
	}
	return time.Duration(days * 24 * float64(time.Hour)), slope
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round4(v float64) float64 { return math.Round(v*10000) / 10000 }
