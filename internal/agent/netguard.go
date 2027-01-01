package agent

// Контроль локальной сети (1.0.309), сторона агента (описание данных —
// internal/report/netguard.go).
//
// Сбор (полная версия на Windows): раз в 5 минут журнал Security читается с
// момента прошлого чтения (PowerShell — netguard_windows.go). Одинаковые
// события одного часа складываются в одно с числом повторов; очередь
// непереданного хранится в netguard.json и уходит с отчётами, пока Zentrix
// CSL её не примет (как история входов, logons.go). На сервере события
// различаются по ID — повторная отправка после сбоя связи дублей не даёт.
//
// Журнал (хранящий агент — главный агент сети, любая версия): пачки событий
// от Zentrix CSL дописываются в netguard\ГГГГ-ММ-ДД.jsonl (строка — событие
// JSON); пачка с уже записанным ID не пишется второй раз, но
// подтверждается. Файлы старше срока хранения (90–365 дней) удаляются.
// Папка наследует защиту папки агента (только SYSTEM и администраторы).
//
// Отчёт: по запросу Zentrix CSL агент отбирает события за период по
// условиям (поиск, вид, пользователь, адрес, папка, компьютер), считает
// сводки по дням, часам суток, пользователям, адресам, папкам и
// компьютерам и присылает их вместе с последними событиями.

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

const (
	ngEvery         = 5 * time.Minute
	ngFirst         = 40 * time.Second
	ngBackfill      = 24 * time.Hour // первое чтение — за сутки назад
	ngUnsentMax     = 20000          // очередь непереданного (старые вытесняются)
	ngSendMax       = 3000           // событий в одном отчёте
	ngAuditEvery    = 24 * time.Hour // повторная попытка включить аудит, если его выключили
	ngRecentBatches = 64
	ngQueryMax      = 5000     // событий в ответе на запрос отчёта
	ngQueryMaxLines = 20000000 // строк журнала за один запрос
	ngTopN          = 30
	ngStoreStateTTL = 10 * time.Minute
	ngScanHostMax   = 256
	ngScanParallel  = 8
	ngScanTimeout   = 10 * time.Second
	ngFieldMax      = 400
	ngStoreBatchMax = 20000 // событий в одной пачке от Zentrix CSL
)

// ngRaw — одно событие журнала Windows (строка EV вывода PowerShell).
type ngRaw struct {
	T                                  time.Time
	Kind, User, IP, WS, Share, Path, X string
}

// ngRead — результат одного чтения журнала.
type ngRead struct {
	Events []ngRaw
	Shares []report.NetGuardShare
	Audit  map[string]string
	Errs   []string
}

type ngMonitor struct {
	mu      sync.Mutex
	dir     string // папка агента
	cfg     *report.NetGuardCfg
	cfgKey  string
	since   time.Time
	unsent  []report.NetGuardEvent
	dropped int
	sentN   int // отправлено с последним отчётом
	sentDr  int
	shares  []report.NetGuardShare
	sharesT time.Time
	audit   map[string]string
	readAt  time.Time
	err     string
	auditAt time.Time
	auditK  string
	// журнал хранящего агента
	batches  []string // ID последних записанных пачек
	storeAck string
	keep     int
	prunedAt time.Time
	stState  *report.NetGuardStoreState
	// отчёт и опрос общих папок (в фоне)
	qID, scanID string
	qOut        *report.NetGuardData
	scanOut     *report.NetGuardScan
	qSent       *report.NetGuardData
	scanSent    *report.NetGuardScan

	Wake chan struct{}
	kick chan struct{}
	now  func() time.Time
	// платформенные функции (nil — нет: не Windows или лёгкая версия)
	collect  func(since time.Time, watch []string) (*ngRead, error)
	setAudit func(shares bool) error
	enum     func(host string) ([]winapi.Share, error)
}

func newNGMonitor(dir string) *ngMonitor {
	m := &ngMonitor{dir: dir, Wake: make(chan struct{}, 1), kick: make(chan struct{}, 1), now: time.Now, keep: report.NetGuardKeepMin}
	m.load()
	return m
}

// NetGuardDir — папка журнала контроля сети на хранящем агенте.
func NetGuardDir() string { return filepath.Join(Dir(), "netguard") }

func (m *ngMonitor) logDir() string { return filepath.Join(m.dir, "netguard") }

type ngSaved struct {
	Since   time.Time              `json:"since"`
	Unsent  []report.NetGuardEvent `json:"unsent,omitempty"`
	Dropped int                    `json:"dropped,omitempty"`
	Batches []string               `json:"batches,omitempty"`
	Ack     string                 `json:"ack,omitempty"`
	Keep    int                    `json:"keep,omitempty"`
	Cfg     *report.NetGuardCfg    `json:"cfg,omitempty"`
	AuditAt time.Time              `json:"auditAt,omitempty"`
	AuditK  string                 `json:"auditK,omitempty"`
}

func (m *ngMonitor) load() {
	b, err := os.ReadFile(filepath.Join(m.dir, "netguard.json"))
	if err != nil {
		return
	}
	var st ngSaved
	if json.Unmarshal(b, &st) != nil {
		return
	}
	m.since, m.unsent, m.dropped, m.batches, m.storeAck = st.Since, st.Unsent, st.Dropped, st.Batches, st.Ack
	m.cfg, m.auditAt, m.auditK = st.Cfg, st.AuditAt, st.AuditK
	m.cfgKey = ngCfgKey(st.Cfg)
	if st.Keep > 0 {
		m.keep = clampKeep(st.Keep)
	}
}

func (m *ngMonitor) saveLocked() {
	st := ngSaved{Since: m.since, Unsent: m.unsent, Dropped: m.dropped, Batches: m.batches, Ack: m.storeAck, Keep: m.keep,
		Cfg: m.cfg, AuditAt: m.auditAt, AuditK: m.auditK}
	b, err := json.Marshal(&st)
	if err != nil {
		return
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return
	}
	tmp := filepath.Join(m.dir, "netguard.json.tmp")
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, filepath.Join(m.dir, "netguard.json"))
	}
}

func clampKeep(d int) int {
	if d < report.NetGuardKeepMin {
		return report.NetGuardKeepMin
	}
	if d > report.NetGuardKeepMax {
		return report.NetGuardKeepMax
	}
	return d
}

func ngCfgKey(c *report.NetGuardCfg) string {
	if c == nil || !c.On {
		return ""
	}
	sh := append([]string(nil), c.Shares...)
	for i := range sh {
		sh[i] = strings.ToLower(sh[i])
	}
	sort.Strings(sh)
	return fmt.Sprintf("%v|%s", c.Audit, strings.Join(sh, "|"))
}

func (m *ngMonitor) wake() {
	select {
	case m.Wake <- struct{}{}:
	default:
	}
}

// on: контроль включён для этого агента.
func (m *ngMonitor) on() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg != nil && m.cfg.On
}

// Loop читает журнал каждые ngEvery, пока контроль включён.
func (m *ngMonitor) Loop(stop <-chan struct{}) {
	if m.collect == nil {
		return
	}
	t := time.NewTimer(ngFirst)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		case <-m.kick:
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
		}
		if m.on() {
			m.readOnce()
		}
		t.Reset(ngEvery)
	}
}

// readOnce: одно чтение журнала (и включение аудита, когда нужно).
func (m *ngMonitor) readOnce() {
	m.mu.Lock()
	cfg := *m.cfg
	since := m.since
	now := m.now()
	doAudit := cfg.Audit && m.setAudit != nil && (m.auditK != m.cfgKey || now.Sub(m.auditAt) > ngAuditEvery && !ngAuditOK(m.audit, len(cfg.Shares) > 0))
	m.mu.Unlock()
	if doAudit {
		err := m.setAudit(len(cfg.Shares) > 0)
		m.mu.Lock()
		m.auditAt, m.auditK = now, m.cfgKey
		m.mu.Unlock()
		if err != nil {
			log.Printf("Контроль сети: не удалось включить аудит Windows: %v", err)
		} else {
			log.Printf("Контроль сети: аудит Windows включён (неудачные входы%s)", map[bool]string{true: ", доступ к общим папкам", false: ""}[len(cfg.Shares) > 0])
		}
	}
	if since.IsZero() || now.Sub(since) > 7*24*time.Hour {
		since = now.Add(-ngBackfill)
	}
	rd, err := m.collect(since, cfg.Shares)
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		m.err = "чтение журнала Security: " + err.Error()
		m.saveLocked()
		return
	}
	m.err = strings.Join(rd.Errs, "; ")
	evs := ngAggregate(rd.Events, cfg.Shares)
	m.appendLocked(evs)
	m.since, m.readAt = now, now
	m.shares, m.sharesT = rd.Shares, now
	if rd.Audit != nil {
		m.audit = rd.Audit
	}
	m.saveLocked()
	if len(evs) > 0 {
		m.wake()
	}
}

func (m *ngMonitor) appendLocked(evs []report.NetGuardEvent) {
	m.unsent = append(m.unsent, evs...)
	if over := len(m.unsent) - ngUnsentMax; over > 0 {
		m.dropped += over
		m.unsent = append([]report.NetGuardEvent(nil), m.unsent[over:]...)
	}
}

// ngAuditOK: нужные подкатегории аудита включены (по выводу auditpol —
// на языке системы: «Success and Failure», «Успех и сбой», «Failure»…).
func ngAuditOK(a map[string]string, shares bool) bool {
	if len(a) == 0 {
		return false
	}
	on := func(k string) bool {
		v := strings.ToLower(a[k])
		return v != "" && !strings.Contains(v, "no auditing") && !strings.Contains(v, "нет аудита")
	}
	if !on("logon") {
		return false
	}
	return !shares || on("fileshare") && on("detailed")
}

// ngID — случайный идентификатор события.
func ngID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func ngField(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > ngFieldMax {
		s = string(r[:ngFieldMax]) + "…"
	}
	return s
}

// ngAggregate складывает одинаковые события одного часа. Общие папки —
// только выбранные (PowerShell уже отфильтровал; повтор — на случай
// старого скрипта или ручного запуска).
func ngAggregate(raw []ngRaw, watch []string) []report.NetGuardEvent {
	w := map[string]bool{}
	for _, s := range watch {
		w[strings.ToLower(strings.TrimSpace(s))] = true
	}
	idx := map[string]*report.NetGuardEvent{}
	var order []*report.NetGuardEvent
	for _, r := range raw {
		if r.T.IsZero() || r.Kind == "" {
			continue
		}
		if (r.Kind == report.NGShareAccess || r.Kind == report.NGShareDeny) && !w[strings.ToLower(r.Share)] {
			continue
		}
		hour := r.T.UTC().Truncate(time.Hour)
		k := strings.Join([]string{r.Kind, strings.ToLower(r.User), r.IP, strings.ToLower(r.WS), strings.ToLower(r.Share),
			strings.ToLower(r.Path), r.X, hour.Format(time.RFC3339)}, "\x1f")
		e := idx[k]
		if e == nil {
			e = &report.NetGuardEvent{ID: ngID(), T: r.T.UTC(), Kind: r.Kind, User: ngField(r.User), IP: ngField(r.IP),
				WS: ngField(r.WS), Share: ngField(r.Share), Path: ngField(r.Path), Text: ngField(r.X), Count: 1}
			idx[k] = e
			order = append(order, e)
			continue
		}
		e.Count++
		t := r.T.UTC()
		if t.Before(e.T) {
			if e.Last.IsZero() {
				e.Last = e.T
			}
			e.T = t
		} else if t.After(e.Last) {
			e.Last = t
		}
	}
	out := make([]report.NetGuardEvent, 0, len(order))
	for _, e := range order {
		if e.Count == 1 {
			e.Count = 0
		}
		if !e.Last.IsZero() && !e.Last.After(e.T) {
			e.Last = time.Time{}
		}
		out = append(out, *e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].T.Before(out[j].T) })
	return out
}

// setCfg — настройка от Zentrix CSL (nil — контроль выключен).
func (m *ngMonitor) setCfg(c *report.NetGuardCfg) {
	m.mu.Lock()
	k := ngCfgKey(c)
	changed := k != m.cfgKey
	wasOff := m.cfg == nil || !m.cfg.On
	m.cfg, m.cfgKey = c, k
	if changed {
		m.saveLocked()
	}
	m.mu.Unlock()
	if changed && c != nil && c.On {
		if wasOff {
			log.Printf("Контроль сети включён: общих папок под контролем — %d", len(c.Shares))
		}
		select {
		case m.kick <- struct{}{}:
		default:
		}
	} else if changed {
		log.Printf("Контроль сети выключен в Zentrix CSL")
	}
}

// attach кладёт в отчёт события, состояние журнала и ответы.
func (m *ngMonitor) attach(rep *report.Report) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rep.NetGuardOK = true
	rep.NetGuardCollect = m.collect != nil
	m.sentN, m.sentDr = 0, 0
	if (m.cfg != nil && m.cfg.On) || len(m.unsent) > 0 || m.dropped > 0 {
		n := len(m.unsent)
		if n > ngSendMax {
			n = ngSendMax
		}
		ng := &report.NetGuardReport{Dropped: m.dropped, Shares: m.shares, SharesAt: m.sharesT, Audit: m.audit, ReadAt: m.readAt, Err: m.err}
		if n > 0 {
			ng.Events = append([]report.NetGuardEvent(nil), m.unsent[:n]...)
		}
		m.sentN, m.sentDr = n, m.dropped
		rep.NetGuard = ng
	}
	if st := m.storeStateLocked(); st != nil {
		rep.NetGuardStore = st
	}
	rep.NetGuardData, m.qSent = m.qOut, m.qOut
	rep.NetGuardScan, m.scanSent = m.scanOut, m.scanOut
}

// sent: Zentrix CSL принял отчёт.
func (m *ngMonitor) sent() {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	if m.sentN > 0 && m.sentN <= len(m.unsent) {
		m.unsent = append([]report.NetGuardEvent(nil), m.unsent[m.sentN:]...)
		changed = true
	}
	if m.sentDr > 0 {
		m.dropped -= m.sentDr
		if m.dropped < 0 {
			m.dropped = 0
		}
		changed = true
	}
	m.sentN, m.sentDr = 0, 0
	if m.qSent != nil && m.qOut == m.qSent {
		m.qOut = nil
	}
	if m.scanSent != nil && m.scanOut == m.scanSent {
		m.scanOut = nil
	}
	m.qSent, m.scanSent = nil, nil
	if changed {
		m.saveLocked()
	}
	if len(m.unsent) > 0 {
		m.wake() // ещё не всё передано: следующий отчёт сразу
	}
}

// ---------------------------------------------------------------- журнал

// store пишет пачку событий от Zentrix CSL; true — подтверждение
// изменилось (его нужно отправить сразу).
func (m *ngMonitor) store(req *report.NetGuardStoreReq) bool {
	if req == nil || req.ID == "" || len(req.ID) > 64 || len(req.Items) > ngStoreBatchMax {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if k := clampKeep(req.Keep); k != m.keep {
		m.keep = k
		m.prunedAt = time.Time{}
	}
	for _, id := range m.batches {
		if id == req.ID {
			// записана раньше, подтверждение потерялось
			changed := m.storeAck != req.ID
			m.storeAck = req.ID
			return changed
		}
	}
	if err := m.writeLocked(req.Items); err != nil {
		m.stState = &report.NetGuardStoreState{Err: err.Error(), At: m.now()}
		log.Printf("Контроль сети: журнал не записан: %v", err)
		return false
	}
	m.batches = append(m.batches, req.ID)
	if len(m.batches) > ngRecentBatches {
		m.batches = m.batches[len(m.batches)-ngRecentBatches:]
	}
	m.storeAck = req.ID
	m.pruneLocked(false)
	m.stState = nil // пересчитать
	m.saveLocked()
	return true
}

func (m *ngMonitor) writeLocked(items []report.NetGuardEvent) error {
	if len(items) == 0 {
		return nil
	}
	dir := m.logDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	byDay := map[string]*strings.Builder{}
	var days []string
	for _, e := range items {
		if e.T.IsZero() {
			continue
		}
		b, err := json.Marshal(e)
		if err != nil {
			continue
		}
		d := e.T.Local().Format("2006-01-02")
		sb := byDay[d]
		if sb == nil {
			sb = &strings.Builder{}
			byDay[d] = sb
			days = append(days, d)
		}
		sb.Write(b)
		sb.WriteString("\n")
	}
	sort.Strings(days)
	for _, d := range days {
		f, err := os.OpenFile(filepath.Join(dir, d+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(byDay[d].String())
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ngDayFiles — файлы журнала (ГГГГ-ММ-ДД → путь), по возрастанию даты.
func ngDayFiles(dir string) ([]string, map[string]os.FileInfo) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil
	}
	var days []string
	info := map[string]os.FileInfo{}
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".jsonl") || len(n) != len("2006-01-02.jsonl") {
			continue
		}
		d := strings.TrimSuffix(n, ".jsonl")
		if _, err := time.Parse("2006-01-02", d); err != nil {
			continue
		}
		if fi, err := e.Info(); err == nil {
			info[d] = fi
			days = append(days, d)
		}
	}
	sort.Strings(days)
	return days, info
}

func (m *ngMonitor) pruneLocked(force bool) {
	now := m.now()
	if !force && now.Sub(m.prunedAt) < time.Hour {
		return
	}
	m.prunedAt = now
	limit := now.AddDate(0, 0, -m.keep).Format("2006-01-02")
	days, _ := ngDayFiles(m.logDir())
	for _, d := range days {
		if d < limit {
			os.Remove(filepath.Join(m.logDir(), d+".jsonl"))
		}
	}
}

func (m *ngMonitor) storeStateLocked() *report.NetGuardStoreState {
	if m.storeAck == "" && m.stState == nil {
		return nil // этот агент журнал не хранит
	}
	now := m.now()
	if m.stState != nil && m.stState.Err == "" && now.Sub(m.stState.At) < ngStoreStateTTL && m.stState.Ack == m.storeAck {
		return m.stState
	}
	m.pruneLocked(false)
	st := &report.NetGuardStoreState{Ack: m.storeAck, Keep: m.keep, Path: m.logDir(), At: now}
	if m.stState != nil && m.stState.Err != "" && now.Sub(m.stState.At) < ngStoreStateTTL {
		st.Err = m.stState.Err
	}
	days, info := ngDayFiles(m.logDir())
	st.Days = len(days)
	for _, d := range days {
		st.Size += info[d].Size()
	}
	if len(days) > 0 {
		st.Oldest = days[0]
	}
	m.stState = st
	return st
}

// ---------------------------------------------------------------- отчёт

// startQuery запускает отбор событий в фоне (один запрос за раз).
func (m *ngMonitor) startQuery(q *report.NetGuardQuery) {
	if q == nil || q.ID == "" {
		return
	}
	m.mu.Lock()
	if q.ID == m.qID {
		m.mu.Unlock()
		return
	}
	m.qID = q.ID
	dir := m.logDir()
	st := m.storeStateLocked()
	m.mu.Unlock()
	go func() {
		d := ngQuery(dir, *q)
		if st != nil {
			c := *st
			d.Store = &c
		}
		log.Printf("Контроль сети: отчёт за %s — %s, событий %d (записей %d)", q.From.Local().Format("02.01.2006"), q.To.Local().Format("02.01.2006"), d.Total, d.Matched)
		m.mu.Lock()
		if m.qID == q.ID {
			m.qOut = d
		}
		m.mu.Unlock()
		m.wake()
	}()
}

func ngMatch(e *report.NetGuardEvent, q *report.NetGuardQuery, ql string) bool {
	if q.Kind != "" && e.Kind != q.Kind {
		return false
	}
	if q.User != "" && !strings.EqualFold(e.User, q.User) {
		return false
	}
	if q.IP != "" && e.IP != q.IP {
		return false
	}
	if q.Share != "" && !strings.EqualFold(ngShareKey(e), q.Share) {
		return false
	}
	if q.Host != "" && !strings.EqualFold(e.Host, q.Host) {
		return false
	}
	if ql != "" {
		s := strings.ToLower(strings.Join([]string{e.Kind, e.Host, e.User, e.IP, e.WS, e.Share, e.Path, e.MAC, e.Text}, " "))
		for _, w := range strings.Fields(ql) {
			if !strings.Contains(s, w) {
				return false
			}
		}
	}
	return true
}

// ngShareKey — папка с компьютером: «SRV\Docs».
func ngShareKey(e *report.NetGuardEvent) string {
	if e.Share == "" {
		return ""
	}
	if e.Host == "" {
		return e.Share
	}
	return e.Host + `\` + e.Share
}

type ngTopAcc map[string]*report.NetGuardTop

func (t ngTopAcc) add(k string, e *report.NetGuardEvent, n int) {
	if k == "" {
		return
	}
	x := t[strings.ToLower(k)]
	if x == nil {
		x = &report.NetGuardTop{Key: k, K: map[string]int{}}
		t[strings.ToLower(k)] = x
	}
	x.N += n
	x.K[e.Kind] += n
	last := e.T
	if e.Last.After(last) {
		last = e.Last
	}
	if last.After(x.Last) {
		x.Last = last
	}
}

func (t ngTopAcc) list() []report.NetGuardTop {
	out := make([]report.NetGuardTop, 0, len(t))
	for _, v := range t {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > ngTopN {
		out = out[:ngTopN]
	}
	return out
}

// ngQuery отбирает события журнала dir по условиям q.
func ngQuery(dir string, q report.NetGuardQuery) *report.NetGuardData {
	d := &report.NetGuardData{ID: q.ID, From: q.From, To: q.To, Items: []report.NetGuardEvent{}, Kinds: map[string]int{}, ByDay: map[string]map[string]int{}}
	max := q.Max
	if max <= 0 || max > ngQueryMax {
		max = ngQueryMax
	}
	if q.To.IsZero() {
		q.To = time.Now()
	}
	ql := strings.ToLower(strings.TrimSpace(q.Q))
	from, to := q.From.Local().Format("2006-01-02"), q.To.Local().Format("2006-01-02")
	days, _ := ngDayFiles(dir)
	users, ips, shares, hosts := ngTopAcc{}, ngTopAcc{}, ngTopAcc{}, ngTopAcc{}
	lines := 0
	for i := len(days) - 1; i >= 0; i-- {
		day := days[i]
		if day < from || day > to {
			continue
		}
		f, err := os.Open(filepath.Join(dir, day+".jsonl"))
		if err != nil {
			d.Err = err.Error()
			continue
		}
		var evs []report.NetGuardEvent
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			lines++
			if lines > ngQueryMaxLines {
				break
			}
			var e report.NetGuardEvent
			if json.Unmarshal(sc.Bytes(), &e) != nil || e.T.IsZero() {
				continue
			}
			if e.T.Before(q.From) || e.T.After(q.To) || !ngMatch(&e, &q, ql) {
				continue
			}
			evs = append(evs, e)
		}
		f.Close()
		sort.SliceStable(evs, func(a, b int) bool { return evs[a].T.After(evs[b].T) })
		for k := range evs {
			e := &evs[k]
			n := e.N()
			d.Total += n
			d.Matched++
			d.Kinds[e.Kind] += n
			dd := e.T.Local().Format("2006-01-02")
			if d.ByDay[dd] == nil {
				d.ByDay[dd] = map[string]int{}
			}
			d.ByDay[dd][e.Kind] += n
			d.ByHour[e.T.Local().Hour()] += n
			users.add(e.User, e, n)
			ip := e.IP
			if ip == "" && e.WS != "" {
				ip = e.WS
			}
			ips.add(ip, e, n)
			shares.add(ngShareKey(e), e, n)
			hosts.add(e.Host, e, n)
			if len(d.Items) < max {
				d.Items = append(d.Items, *e)
			} else {
				d.Truncated = true
			}
		}
		if lines > ngQueryMaxLines {
			d.Truncated = true
			d.Err = "слишком много событий за период — показана часть; сузьте период или условия"
			break
		}
	}
	d.Users, d.IPs, d.Shares, d.Hosts = users.list(), ips.list(), shares.list(), hosts.list()
	return d
}

// ---------------------------------------------------------------- общие папки

// startScan опрашивает общие папки этого компьютера и компьютеров сети.
func (m *ngMonitor) startScan(req *report.NetGuardScanReq, self string) {
	if req == nil || req.ID == "" || m.enum == nil {
		return
	}
	m.mu.Lock()
	if req.ID == m.scanID {
		m.mu.Unlock()
		return
	}
	m.scanID = req.ID
	m.mu.Unlock()
	go func() {
		out := ngScan(m.enum, req, self)
		log.Printf("Контроль сети: опрос общих папок — найдено %d, ошибок %d", len(out.Shares), len(out.Errors))
		m.mu.Lock()
		if m.scanID == req.ID {
			m.scanOut = out
		}
		m.mu.Unlock()
		m.wake()
	}()
}

// ngLocalShare — общая папка этого компьютера.
func ngLocalShare(host string, s winapi.Share) report.NetGuardShare {
	return report.NetGuardShare{Host: host, Name: s.Name, Path: s.Path, Remark: s.Remark, Local: true}
}

func ngScan(enum func(string) ([]winapi.Share, error), req *report.NetGuardScanReq, self string) *report.NetGuardScan {
	out := &report.NetGuardScan{ID: req.ID, Shares: []report.NetGuardShare{}}
	if list, err := enum(""); err != nil {
		out.Errors = append(out.Errors, "этот компьютер: "+err.Error())
	} else {
		for _, s := range list {
			if s.UserShare() {
				out.Shares = append(out.Shares, ngLocalShare(self, s))
			}
		}
	}
	hosts := req.Hosts
	if len(hosts) > ngScanHostMax {
		hosts = hosts[:ngScanHostMax]
	}
	type res struct {
		ip   string
		list []winapi.Share
		err  error
	}
	ch := make(chan res, len(hosts))
	sem := make(chan struct{}, ngScanParallel)
	for _, h := range hosts {
		ip := net.ParseIP(strings.TrimSpace(h))
		if ip == nil || ip.To4() == nil {
			ch <- res{ip: h, err: fmt.Errorf("неверный адрес")}
			continue
		}
		go func(ip string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			done := make(chan res, 1)
			go func() {
				l, err := enum(ip)
				done <- res{ip, l, err}
			}()
			select {
			case r := <-done:
				ch <- r
			case <-time.After(ngScanTimeout):
				ch <- res{ip: ip, err: fmt.Errorf("нет ответа за %d с", int(ngScanTimeout/time.Second))}
			}
		}(ip.String())
	}
	for range hosts {
		r := <-ch
		if r.err != nil {
			out.Errors = append(out.Errors, r.ip+": "+r.err.Error())
			continue
		}
		for _, s := range r.list {
			if s.UserShare() {
				out.Shares = append(out.Shares, report.NetGuardShare{Host: r.ip, IP: r.ip, Name: s.Name, Path: s.Path, Remark: s.Remark})
			}
		}
	}
	sort.Strings(out.Errors)
	sort.SliceStable(out.Shares, func(i, j int) bool {
		a, b := out.Shares[i], out.Shares[j]
		if a.Local != b.Local {
			return a.Local
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
	return out
}

// ---------------------------------------------------------------- разбор

// ngLogonReason — причина неудачного входа по коду состояния 4625 / 4771.
func ngLogonReason(status, sub string) string {
	s := strings.ToLower(strings.TrimSpace(sub))
	if s == "" || s == "0x0" {
		s = strings.ToLower(strings.TrimSpace(status))
	}
	switch s {
	case "0xc000006a":
		return "неверный пароль"
	case "0xc0000064":
		return "нет такой учётной записи"
	case "0xc0000234":
		return "учётная запись заблокирована"
	case "0xc0000072":
		return "учётная запись отключена"
	case "0xc000006f":
		return "вход в запрещённое время"
	case "0xc0000070":
		return "вход с этого компьютера запрещён"
	case "0xc0000071", "0xc0000224":
		return "срок действия пароля истёк"
	case "0xc0000193":
		return "срок действия учётной записи истёк"
	case "0xc000015b":
		return "этот тип входа запрещён"
	case "0xc0000133":
		return "часы компьютеров расходятся"
	case "0x18":
		return "Kerberos: неверный пароль"
	case "0x6":
		return "Kerberos: нет такой учётной записи"
	case "0x12":
		return "Kerberos: учётная запись отключена, заблокирована или истекла"
	case "0x17":
		return "Kerberos: срок действия пароля истёк"
	case "0x25":
		return "Kerberos: часы компьютеров расходятся"
	}
	if s == "" {
		return ""
	}
	return "код " + s
}

// ngAccess — расшифровка маски доступа 5145 (что пытались сделать).
func ngAccess(mask string) string {
	var v uint64
	if _, err := fmt.Sscanf(strings.ToLower(strings.TrimSpace(mask)), "0x%x", &v); err != nil {
		return ""
	}
	var out []string
	add := func(bit uint64, s string) {
		if v&bit != 0 {
			out = append(out, s)
		}
	}
	add(0x1, "чтение")
	add(0x2|0x4, "запись")
	add(0x10000, "удаление")
	add(0x40000|0x80000, "смена прав")
	add(0x20, "запуск")
	if len(out) == 0 {
		return ""
	}
	// одинаковые подряд (0x2|0x4) — одна строка
	seen := map[string]bool{}
	var u []string
	for _, s := range out {
		if !seen[s] {
			seen[s] = true
			u = append(u, s)
		}
	}
	return strings.Join(u, ", ")
}

// parseNetGuard разбирает вывод psNetGuard: строки TAG<TAB>k=v….
func parseNetGuard(out []byte, host string) *ngRead {
	rd := &ngRead{Audit: map[string]string{}}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		kv := map[string]string{}
		for _, p := range f[1:] {
			if i := strings.IndexByte(p, '='); i > 0 {
				kv[p[:i]] = p[i+1:]
			}
		}
		switch f[0] {
		case "AUD":
			for _, k := range []string{"logon", "fileshare", "detailed"} {
				if v, ok := kv[k]; ok {
					rd.Audit[k] = strings.TrimSpace(v)
				}
			}
		case "ERR":
			if kv["msg"] != "" {
				rd.Errs = append(rd.Errs, ngField(kv["msg"]))
			}
		case "EV":
			t, err := time.Parse(time.RFC3339Nano, kv["t"])
			if err != nil {
				continue
			}
			r := ngRaw{T: t, User: kv["user"], IP: strings.TrimPrefix(kv["ip"], "::ffff:"), WS: kv["ws"], Share: kv["share"], Path: kv["path"]}
			if r.IP == "-" || r.IP == "::1" || r.IP == "127.0.0.1" {
				r.IP = ""
			}
			switch kv["id"] {
			case "5140":
				r.Kind = report.NGShareAccess
			case "5145":
				r.Kind, r.X = report.NGShareDeny, ngAccess(kv["mask"])
			case "4625":
				r.Kind = report.NGLogonFail
				var parts []string
				if why := ngLogonReason(kv["status"], kv["sub"]); why != "" {
					parts = append(parts, why)
				}
				if lt := map[string]string{"3": "сетевой вход", "8": "вход с открытым паролем", "10": "удалённый рабочий стол"}[kv["lt"]]; lt != "" {
					parts = append(parts, lt)
				}
				r.X = strings.Join(parts, "; ")
			case "4771":
				r.Kind, r.X = report.NGLogonFail, ngLogonReason(kv["status"], "")
			case "4740":
				r.Kind, r.X = report.NGLockout, "учётная запись заблокирована после неудачных входов"
			case "1102":
				r.Kind, r.X = report.NGLogCleared, "журнал безопасности очищен"
			default:
				continue
			}
			rd.Events = append(rd.Events, r)
		}
	}
	return rd
}
