package admin

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/probe"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Standby server (failover), the part that runs on an administrator
// workstation (see failover.go for the main server part and the overview).
//
//   - every minute: hello to the main server (addresses, port, reachability
//     of the clients' hosts) -> the plan of candidates and this workstation's
//     place in it;
//   - every 5 minutes (role "full", not switched off): the replica — a copy
//     of the server data with the TLS certificate, stored under DPAPI in
//     standby\replica.bin;
//   - with a replica, the workstation listens on the agent port with the
//     certificate of the server: agents check it (/api/failover/ping), other
//     workstations ask its state (/api/failover/peer);
//   - the main server is probed every 10 s. When it is silent for AfterSec
//     (60 s), the workstation asks the other candidates: if one already is a
//     standby, it switches to it; if one still sees the main server, nothing
//     happens (the problem is local); otherwise the candidate number N waits
//     (N-1)*30 s more and takes over: a second copy of the program (a
//     headless App with the replica data in standby\server) monitors the
//     clients, receives agent reports and serves the workstations on the
//     same listener;
//   - when the main server answers again, the standby asks agents to go back
//     (GoPrimary), after ~75 s sends what happened meanwhile to the main
//     server (POST /api/failover/return) and stops.

const (
	foTick          = 5 * time.Second
	foProbeEvery    = 10 * time.Second
	foHostsEvery    = 10 * time.Minute
	foPeerEvery     = 10 * time.Second
	foReturnDelay   = 75 * time.Second
	foReplicaMaxAge = 7 * 24 * time.Hour // older replicas are not used for a takeover
)

// standbyInfo is set in the App that works as the standby server.
type standbyInfo struct {
	From      time.Time `json:"from"`
	Reason    string    `json:"reason"` // auto | manual
	Name      string    `json:"name"`   // this workstation
	Host      string    `json:"host"`
	MainDown  time.Time `json:"mainDown"`
	ReplicaAt time.Time `json:"replicaAt"`
	Returning bool      `json:"returning"`
	ReturnAt  time.Time `json:"returnAt,omitempty"`
	ReturnTo  string    `json:"returnTo,omitempty"` // "" = the main server, else the name of a better standby
	ReturnErr string    `json:"returnErr,omitempty"`
}

// peerStatus is the answer of a workstation to /api/failover/peer.
type peerStatus struct {
	Service     string    `json:"service"`
	UserID      string    `json:"userId"`
	Name        string    `json:"name"`
	Host        string    `json:"host"`
	Standby     bool      `json:"standby"`
	StandbyFrom time.Time `json:"standbyFrom,omitempty"`
	Returning   bool      `json:"returning,omitempty"`
	Rank        int       `json:"rank"`
	SeesServer  bool      `json:"seesServer"`
}

type foWorkstation struct {
	a   *App
	dir string // %APPDATA%\Zentrix CSL\standby

	mu sync.Mutex
	// from the main server
	hello     *foHelloReply
	helloAt   time.Time
	helloErr  string
	replicaAt time.Time // creation time of the stored replica
	replicaOK time.Time // last successful download
	replErr   string
	certPEM   []byte
	keyPEM    []byte
	// listener on the agent port
	srv       *http.Server
	port      int
	certFP    string
	listenErr string
	// reachability of the clients' hosts from this computer
	hostsOK, hostsTotal int
	hostsMs             float64
	hostsAt             time.Time
	// own probe of the main server
	mainOK     bool
	mainOKAt   time.Time
	mainDown   time.Time // since when the main server does not answer
	mainStreak int       // successful probes in a row
	mainErr    string
	// the standby role on this computer
	sb        *App
	sbHandler http.Handler
	// a standby server on another workstation in use
	using      *remoteConn
	usingName  string
	usingID    string
	usingFails int
	// what is going on, for the interface
	state   string
	stateAt time.Time
	peers   []peerView
	started time.Time
	busy    bool // a takeover / return is in progress
	// returnTo: the better standby server the data go to (nil = the main one)
	returnTo *remoteConn
	addrsFn  func() []string // tests
}

func certFingerprint(c tls.Certificate) string {
	if len(c.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(sum[:])
}

type peerView struct {
	Name   string      `json:"name"`
	Rank   int         `json:"rank"`
	OK     bool        `json:"ok"`
	Error  string      `json:"error,omitempty"`
	Status *peerStatus `json:"status,omitempty"`
}

func (a *App) startFailoverWorkstation() {
	if a.rc == nil || a.fo != nil {
		return
	}
	f := &foWorkstation{a: a, dir: filepath.Join(a.dir, "standby"), started: time.Now()}
	os.MkdirAll(f.dir, 0700)
	a.fo = f
	go f.loop()
}

func (a *App) stopFailoverWorkstation() {
	f := a.fo
	if f == nil {
		return
	}
	f.mu.Lock()
	sb, srv := f.sb, f.srv
	f.sb, f.srv = nil, nil
	f.mu.Unlock()
	if sb != nil {
		// the program is closed while it works as the standby server: the
		// other workstations will elect another one
		sb.mu.Lock()
		sb.logLocked("warning", "", "Резервный сервер остановлен", "Программа на этом компьютере закрыта")
		sb.mu.Unlock()
		sb.stopStandbyApp()
	}
	if srv != nil {
		srv.Close()
	}
}

func (f *foWorkstation) setState(s string) {
	f.mu.Lock()
	if f.state != s {
		f.state, f.stateAt = s, time.Now()
	}
	f.mu.Unlock()
}

func (f *foWorkstation) settings() Settings { return f.a.Settings() }

func (f *foWorkstation) loop() {
	f.loadStoredReplica()
	var nextProbe, nextHello, nextReplica, nextHosts, nextPeers time.Time
	for {
		select {
		case <-f.a.quit:
			return
		case <-time.After(foTick):
		}
		now := time.Now()
		if !now.Before(nextProbe) {
			nextProbe = now.Add(foProbeEvery)
			f.probeMain()
		}
		f.mu.Lock()
		mainOK, sb, using := f.mainOK, f.sb, f.using
		eligible := f.eligibleLocked()
		f.mu.Unlock()
		if mainOK && sb == nil {
			if !now.Before(nextHello) {
				nextHello = now.Add(foHelloEvery)
				f.doHello()
			}
			if eligible && !now.Before(nextReplica) {
				nextReplica = now.Add(foReplicaEvery)
				if err := f.fetchReplica(); err != nil {
					nextReplica = now.Add(time.Minute)
				}
			}
			if !now.Before(nextHosts) {
				nextHosts = now.Add(foHostsEvery)
				go f.checkHosts()
			}
		}
		if !eligible {
			f.closeListener()
		}
		switch {
		case sb != nil:
			f.standbyStep(now, &nextPeers)
		case using != nil:
			f.usingStep(now, &nextPeers)
		default:
			f.electStep(now, &nextPeers)
		}
	}
}

// eligibleLocked: this workstation may become the standby (keeps a replica
// and listens on the agent port).
func (f *foWorkstation) eligibleLocked() bool {
	if f.a.Settings().StandbyOff {
		return false
	}
	if f.hello == nil {
		return len(f.certPEM) > 0 // after a restart: the stored replica
	}
	return f.a.rcStateRole() == "full" || f.hello.Key != ""
}

func (a *App) rcStateRole() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.rcState.Role
}

// ---------------------------------------------------------------- main server

func (f *foWorkstation) probeMain() {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	_, err := f.a.rc.whoami(ctx)
	cancel()
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		if !f.mainOK && !f.mainDown.IsZero() {
			log.Printf("failover: основной сервер снова отвечает")
		}
		f.mainOK, f.mainOKAt, f.mainDown, f.mainErr = true, now, time.Time{}, ""
		f.mainStreak++
		return
	}
	if f.mainOK || f.mainDown.IsZero() {
		f.mainDown = now
		if !f.mainOKAt.IsZero() {
			f.mainDown = f.mainOKAt
		}
		log.Printf("failover: основной сервер не отвечает: %v", err)
	}
	f.mainOK, f.mainStreak, f.mainErr = false, 0, err.Error()
}

func (f *foWorkstation) localAddrs() []string {
	var out []string
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			ipn, ok := ad.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, ipn.IP.String())
		}
	}
	// the address the main server is reached from goes first
	if c, err := net.DialTimeout("udp", f.a.rc.info.base.Host, time.Second); err == nil {
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP.To4() != nil {
			out = append([]string{ua.IP.String()}, without(out, ua.IP.String())...)
		}
		c.Close()
	}
	return out
}

func (f *foWorkstation) doHello() {
	host, _ := os.Hostname()
	s := f.settings()
	f.mu.Lock()
	req := foHello{Host: host, Port: f.port, Version: version.Version, CanStandby: !s.StandbyOff,
		Listening: f.srv != nil, ListenErr: f.listenErr, ReplicaAt: f.replicaAt,
		HostsOK: f.hostsOK, HostsTotal: f.hostsTotal, HostsMs: f.hostsMs}
	f.mu.Unlock()
	if f.addrsFn != nil {
		req.Addrs = f.addrsFn()
	} else {
		req.Addrs = f.localAddrs()
	}
	var resp foHelloReply
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	err := f.a.rc.do(ctx, "POST", "failover/hello", req, &resp)
	cancel()
	f.mu.Lock()
	defer f.mu.Unlock()
	if err != nil {
		f.helloErr = err.Error()
		if strings.Contains(err.Error(), "не сервер Zentrix CSL") || strings.Contains(err.Error(), "404") {
			f.helloErr = "сервер старой версии — обновите Zentrix CSL на сервере до 1.0.8 или новее"
		}
		return
	}
	f.hello, f.helloAt, f.helloErr = &resp, time.Now(), ""
	if b, err := json.Marshal(&resp); err == nil {
		if enc, err := winapi.Protect(b); err == nil {
			writeFileAtomic(filepath.Join(f.dir, "plan.bin"), enc) // the plan survives a restart while the server is down
		}
	}
	if resp.AgentPort > 0 && f.port != resp.AgentPort && f.srv != nil {
		go f.restartListener()
	}
}

// ---------------------------------------------------------------- replica

func (f *foWorkstation) replicaPath() string { return filepath.Join(f.dir, "replica.bin") }

func (f *foWorkstation) fetchReplica() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b, err := f.a.rc.raw(ctx, "GET", "failover/replica", nil, "")
	if err == nil {
		var p *replicaPayload
		if p, err = decodeReplica(b); err == nil {
			enc, perr := winapi.Protect(b)
			if perr != nil {
				err = fmt.Errorf("шифрование копии: %v", perr)
			} else if err = writeFileAtomic(f.replicaPath(), enc); err == nil {
				f.mu.Lock()
				changed := !bytes.Equal(f.certPEM, p.CertPEM)
				f.replicaAt, f.replicaOK, f.replErr = p.Created, time.Now(), ""
				f.certPEM, f.keyPEM = p.CertPEM, p.KeyPEM
				if p.Data != nil && p.Data.Settings.AgentPort > 0 {
					changed = changed || f.port != p.Data.Settings.AgentPort
					f.port = p.Data.Settings.AgentPort
				}
				running := f.srv != nil
				f.mu.Unlock()
				if changed || !running {
					f.restartListener()
				}
				return nil
			}
		}
	}
	f.mu.Lock()
	f.replErr = err.Error()
	f.mu.Unlock()
	return err
}

func decodeReplica(b []byte) (*replicaPayload, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("неверная копия данных: %v", err)
	}
	var p replicaPayload
	if err := json.NewDecoder(io.LimitReader(zr, 2<<30)).Decode(&p); err != nil { // audit: bounded
		return nil, fmt.Errorf("неверная копия данных: %v", err)
	}
	if p.Data == nil || len(p.CertPEM) == 0 || len(p.KeyPEM) == 0 {
		return nil, errors.New("в копии данных нет настроек или сертификата сервера")
	}
	return &p, nil
}

func (f *foWorkstation) readReplica() (*replicaPayload, error) {
	enc, err := os.ReadFile(f.replicaPath())
	if err != nil {
		return nil, errors.New("на этом компьютере ещё нет копии данных сервера")
	}
	b, err := winapi.Unprotect(enc)
	if err != nil {
		return nil, fmt.Errorf("не удалось расшифровать копию данных: %v", err)
	}
	return decodeReplica(b)
}

func (f *foWorkstation) loadStoredReplica() {
	if enc, err := os.ReadFile(filepath.Join(f.dir, "plan.bin")); err == nil {
		if b, err := winapi.Unprotect(enc); err == nil {
			var h foHelloReply
			if json.Unmarshal(b, &h) == nil {
				f.mu.Lock()
				f.hello = &h
				f.mu.Unlock()
			}
		}
	}
	if f.settings().StandbyOff {
		return
	}
	p, err := f.readReplica()
	if err != nil {
		return
	}
	f.mu.Lock()
	f.replicaAt, f.certPEM, f.keyPEM = p.Created, p.CertPEM, p.KeyPEM
	f.port = p.Data.Settings.AgentPort
	f.mu.Unlock()
	f.restartListener()
}

// ---------------------------------------------------------------- listener

func (f *foWorkstation) restartListener() {
	f.mu.Lock()
	old := f.srv
	f.srv = nil
	certPEM, keyPEM, port := f.certPEM, f.keyPEM, f.port
	f.mu.Unlock()
	if old != nil {
		old.Close()
	}
	if len(certPEM) == 0 {
		return
	}
	if port <= 0 {
		port = 8766
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err == nil {
		var ln net.Listener
		if ln, err = net.Listen("tcp", ":"+strconv.Itoa(port)); err == nil {
			srv := &http.Server{Handler: f.handler(), ReadHeaderTimeout: 15 * time.Second, ReadTimeout: 120 * time.Second,
				IdleTimeout: 2 * time.Minute, MaxHeaderBytes: maxHeaderBytes, ErrorLog: log.New(io.Discard, "", 0)}
			tl := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
			f.mu.Lock()
			f.srv, f.port, f.listenErr = srv, port, ""
			f.certFP = certFingerprint(cert)
			f.mu.Unlock()
			go srv.Serve(tl)
			log.Printf("failover: рабочее место слушает порт %d (готово стать резервным сервером)", port)
			return
		}
	}
	f.mu.Lock()
	f.listenErr = err.Error()
	f.mu.Unlock()
	log.Printf("failover: порт %d: %v", port, err)
}

func (f *foWorkstation) closeListener() {
	f.mu.Lock()
	srv, sb := f.srv, f.sb
	if sb == nil {
		f.srv = nil
	}
	f.mu.Unlock()
	if srv != nil && sb == nil {
		srv.Close()
	}
}

// handler serves the agent port of the workstation.
func (f *foWorkstation) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		switch r.URL.Path {
		case "/api/failover/ping":
			f.mu.Lock()
			sb := f.sb != nil
			f.mu.Unlock()
			host, _ := os.Hostname()
			writeJSON(w, map[string]interface{}{"service": "Zentrix CSL", "version": version.Version, "standby": sb, "host": host})
			return
		case "/api/failover/peer":
			f.mu.Lock()
			key := ""
			if f.hello != nil {
				key = f.hello.Key
			}
			f.mu.Unlock()
			got := r.Header.Get("X-NM-Key")
			if key == "" || subtle.ConstantTimeCompare([]byte(got), []byte(key)) != 1 {
				time.Sleep(time.Second)
				writeErr(w, 403, "неверный ключ")
				return
			}
			writeJSON(w, f.peerStatus())
			return
		}
		f.mu.Lock()
		h := f.sbHandler
		f.mu.Unlock()
		if h != nil {
			h.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeErr(w, 503, "это рабочее место Zentrix CSL: сейчас оно не работает как сервер")
			return
		}
		remotePage(w, 503, "Это рабочее место Zentrix CSL", "Оно станет сервером, только если основной сервер перестанет отвечать.", false)
	})
}

func (f *foWorkstation) peerStatus() peerStatus {
	host, _ := os.Hostname()
	f.mu.Lock()
	defer f.mu.Unlock()
	ps := peerStatus{Service: "Zentrix CSL", Host: host, SeesServer: f.mainOK && time.Since(f.mainOKAt) < 30*time.Second}
	if f.hello != nil {
		ps.UserID, ps.Rank = f.hello.UserID, f.hello.Rank
		for _, pe := range f.hello.Plan {
			if pe.UserID == ps.UserID {
				ps.Name = pe.Name
			}
		}
	}
	if f.sb != nil {
		ps.Standby = true
		f.sb.mu.RLock()
		if f.sb.standby != nil {
			ps.StandbyFrom, ps.Returning = f.sb.standby.From, f.sb.standby.Returning
		}
		f.sb.mu.RUnlock()
	}
	return ps
}

// ---------------------------------------------------------------- hosts

// checkHosts measures the channel of this computer to the clients.
func (f *foWorkstation) checkHosts() int {
	f.mu.Lock()
	var targets []foTarget
	if f.hello != nil {
		targets = f.hello.Targets
	}
	f.mu.Unlock()
	if len(targets) == 0 {
		return -1
	}
	type res struct {
		ok bool
		ms float64
	}
	out := make([]res, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t foTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			ip, err := probe.Resolve4(ctx, t.Address)
			if err != nil {
				return
			}
			if t.Ping {
				if r := probe.Ping(ip, nil, 2*time.Second); r.OK {
					out[i] = res{true, r.Ms}
					return
				}
			}
			for _, p := range t.Ports {
				if r := probe.TCP(ctx, ip.String(), p, nil, 3*time.Second); r.OK {
					out[i] = res{true, r.Ms}
					return
				}
			}
		}(i, t)
	}
	wg.Wait()
	ok, ms := 0, 0.0
	for _, r := range out {
		if r.ok {
			ok++
			ms += r.ms
		}
	}
	f.mu.Lock()
	f.hostsOK, f.hostsTotal, f.hostsAt = ok, len(targets), time.Now()
	f.hostsMs = 0
	if ok > 0 {
		f.hostsMs = float64(int(ms/float64(ok)*10)) / 10
	}
	f.mu.Unlock()
	return ok
}

// ---------------------------------------------------------------- peers

func (f *foWorkstation) peerConn(addr string, port int) *remoteConn {
	ci := f.a.rc.info
	return newRemoteConn(&connInfo{base: &url.URL{Scheme: "https", Host: net.JoinHostPort(addr, strconv.Itoa(port))}, token: ci.token, fp: ci.fp})
}

type peerAnswer struct {
	entry PlanEntry
	conn  *remoteConn
	st    *peerStatus
	err   error
}

// queryPeers asks the other candidates of the plan about their state.
func (f *foWorkstation) queryPeers() []peerAnswer {
	f.mu.Lock()
	var plan []PlanEntry
	key, me := "", ""
	if f.hello != nil {
		plan, key, me = f.hello.Plan, f.hello.Key, f.hello.UserID
	}
	f.mu.Unlock()
	var out []peerAnswer
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, pe := range plan {
		if pe.UserID == me {
			continue
		}
		wg.Add(1)
		go func(pe PlanEntry) {
			defer wg.Done()
			ans := peerAnswer{entry: pe}
			for _, ad := range pe.Addrs {
				c := f.peerConn(ad, pe.Port)
				st, err := c.peer(key)
				if err == nil {
					ans.conn, ans.st, ans.err = c, st, nil
					break
				}
				ans.err = err
			}
			mu.Lock()
			out = append(out, ans)
			mu.Unlock()
		}(pe)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].entry.Rank < out[j].entry.Rank })
	var views []peerView
	for _, p := range out {
		v := peerView{Name: p.entry.Name, Rank: p.entry.Rank, OK: p.err == nil, Status: p.st}
		if p.err != nil {
			v.Error = p.err.Error()
		}
		views = append(views, v)
	}
	f.mu.Lock()
	f.peers = views
	f.mu.Unlock()
	return out
}

func (rc *remoteConn) peer(key string) (*peerStatus, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", rc.info.base.String()+"/api/failover/peer", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-NM-Key", key)
	resp, err := rc.client.Do(req)
	if err != nil {
		return nil, errors.New(netErrText(err))
	}
	defer resp.Body.Close()
	var st peerStatus
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 || json.Unmarshal(b, &st) != nil || st.Service != "Zentrix CSL" {
		return nil, fmt.Errorf("ответ HTTP %d", resp.StatusCode)
	}
	return &st, nil
}

// raw performs a request and returns the body as is.
func (rc *remoteConn) raw(ctx context.Context, method, path string, body []byte, encoding string) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rc.info.base.String()+"/api/"+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+rc.info.token)
	req.Header.Set("X-ZentrixCSL", "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	cl := *rc.client
	cl.Timeout = 3 * time.Minute
	resp, err := cl.Do(req)
	if err != nil {
		return nil, errors.New(netErrText(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 300<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return nil, errors.New(e.Error)
		}
		return nil, fmt.Errorf("ответ сервера: HTTP %d", resp.StatusCode)
	}
	return b, nil
}

// ---------------------------------------------------------------- election

func (f *foWorkstation) afterSec() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hello != nil && f.hello.AfterSec > 0 {
		return time.Duration(f.hello.AfterSec) * time.Second
	}
	return foDefaultAfter * time.Second
}

func (f *foWorkstation) electStep(now time.Time, nextPeers *time.Time) {
	f.mu.Lock()
	mainOK, down, hello := f.mainOK, f.mainDown, f.hello
	f.mu.Unlock()
	if mainOK || down.IsZero() {
		f.setState("")
		return
	}
	after := f.afterSec()
	silent := now.Sub(down)
	if silent < after {
		f.setState(fmt.Sprintf("Основной сервер не отвечает %d с — ожидание (резерв включится через %d с)", int(silent.Seconds()), int((after - silent).Seconds())))
		return
	}
	if hello == nil {
		f.setState("Основной сервер не отвечает, но план резервирования ещё не получен с него — автоматическое переключение невозможно")
		return
	}
	if !hello.Enabled {
		f.setState("Основной сервер не отвечает. Резервный сервер выключен в его настройках")
		return
	}
	if now.Before(*nextPeers) {
		return
	}
	*nextPeers = now.Add(foPeerEvery)
	peers := f.queryPeers()
	var best *peerAnswer
	for i := range peers {
		p := &peers[i]
		if p.st != nil && p.st.Standby && !p.st.Returning && (best == nil || p.entry.Rank < best.entry.Rank) {
			best = p
		}
	}
	if best != nil {
		f.switchTo(best.conn, best.entry)
		return
	}
	for _, p := range peers {
		if p.st != nil && p.st.SeesServer {
			f.setState("Основной сервер не отвечает этому компьютеру, но рабочее место «" + p.entry.Name + "» его видит — вероятно, проблема со связью здесь. Резерв не включается")
			return
		}
	}
	f.mu.Lock()
	rank := hello.Rank
	ready := f.srv != nil && len(f.certPEM) > 0 && !f.replicaAt.IsZero() && now.Sub(f.replicaAt) < foReplicaMaxAge && !f.a.Settings().StandbyOff
	busy := f.busy
	f.mu.Unlock()
	if busy {
		return
	}
	if rank <= 0 || !ready {
		f.setState("Основной сервер не отвечает с " + down.Format("15:04:05") + ". Ожидание резервного сервера (это рабочее место не кандидат: " + firstNonEmpty(hello.NotWhy, "нет копии данных или порт закрыт") + ")")
		return
	}
	wait := after + time.Duration(rank-1)*foRankDelay
	if silent < wait {
		f.setState(fmt.Sprintf("Основной сервер не отвечает. Это рабочее место — резерв №%d: роль сервера будет взята через %d с, если раньше её не возьмёт резерв с меньшим номером", rank, int((wait - silent).Seconds())))
		return
	}
	if ok := f.checkHosts(); ok == 0 {
		f.setState("Основной сервер не отвечает, но и узлы клиентов с этого компьютера недоступны — похоже, нет связи здесь. Роль сервера не берётся")
		return
	}
	if err := f.becomeStandby("auto"); err != nil {
		f.setState("Не удалось стать резервным сервером: " + err.Error())
	}
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// switchTo makes this workstation work with a standby server on another one.
func (f *foWorkstation) switchTo(c *remoteConn, pe PlanEntry) {
	f.mu.Lock()
	f.using, f.usingName, f.usingID, f.usingFails = c, pe.Name, pe.UserID, 0
	down := f.mainDown
	f.mu.Unlock()
	f.a.curRC.Store(c)
	f.setState("Основной сервер не отвечает с " + down.Format("15:04") + ". Работа через резервный сервер «" + pe.Name + "»")
	log.Printf("failover: переключение на резервный сервер %s (%s)", pe.Name, c.info.base.Host)
	a := f.a
	a.mu.Lock()
	a.logLocked("warning", "", "Рабочее место переключено на резервный сервер «"+pe.Name+"»", "Основной сервер не отвечает с "+down.Format("02.01 15:04"))
	sound := a.soundAllowedLocked("")
	a.mu.Unlock()
	if a.tray != nil {
		a.tray.Notify("Переключено на резервный сервер", "Основной сервер Zentrix CSL не отвечает. Данные — с резервного сервера «"+pe.Name+"»", winapi.NotifyWarning)
	}
	if sound {
		winapi.PlayWav(soundWarning)
	}
}

func (f *foWorkstation) backToMain(why string) {
	f.mu.Lock()
	name := f.usingName
	f.using, f.usingName, f.usingID = nil, "", ""
	f.mu.Unlock()
	f.a.curRC.Store(nil)
	f.setState("")
	a := f.a
	a.mu.Lock()
	a.logLocked("ok", "", why, "Резервный сервер: «"+name+"»")
	a.mu.Unlock()
	if a.tray != nil {
		a.tray.Notify(why, "Рабочее место снова работает с основным сервером", winapi.NotifyInfo)
	}
}

func (f *foWorkstation) usingStep(now time.Time, nextPeers *time.Time) {
	f.mu.Lock()
	mainOK, streak, using := f.mainOK, f.mainStreak, f.using
	key := ""
	if f.hello != nil {
		key = f.hello.Key
	}
	f.mu.Unlock()
	if mainOK && streak >= 2 {
		f.backToMain("Основной сервер восстановлен")
		return
	}
	if now.Before(*nextPeers) {
		return
	}
	*nextPeers = now.Add(15 * time.Second)
	st, err := using.peer(key)
	f.mu.Lock()
	if err != nil || !st.Standby {
		f.usingFails++
	} else {
		f.usingFails = 0
	}
	fails := f.usingFails
	name := f.usingName
	f.mu.Unlock()
	if fails >= 3 || (err == nil && !st.Standby) {
		f.mu.Lock()
		f.using, f.usingName, f.usingID = nil, "", ""
		f.mu.Unlock()
		f.a.curRC.Store(nil)
		f.setState("Резервный сервер «" + name + "» больше не отвечает — поиск другого")
		log.Printf("failover: резервный сервер %s не отвечает", name)
	}
}

// ---------------------------------------------------------------- the standby role

// becomeStandby starts the standby server on this computer.
func (f *foWorkstation) becomeStandby(reason string) error {
	f.mu.Lock()
	if f.sb != nil || f.busy {
		f.mu.Unlock()
		return errors.New("уже выполняется")
	}
	f.busy = true
	down := f.mainDown
	port, running := f.port, f.srv != nil
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.busy = false
		f.mu.Unlock()
	}()
	p, err := f.readReplica()
	if err != nil {
		return err
	}
	if !running {
		f.restartListener()
		f.mu.Lock()
		running, port = f.srv != nil, f.port
		lerr := f.listenErr
		f.mu.Unlock()
		if !running {
			return errors.New("не удалось открыть порт " + strconv.Itoa(port) + ": " + lerr)
		}
	}
	host, _ := os.Hostname()
	name := f.a.remoteInfo().User
	if name == "" {
		name = host
	}
	if down.IsZero() {
		down = time.Now()
	}
	info := &standbyInfo{From: time.Now(), Reason: reason, Name: name, Host: host, MainDown: down, ReplicaAt: p.Created}
	sb, err := newStandbyApp(filepath.Join(f.dir, "server"), p, info)
	if err != nil {
		return err
	}
	sb.runStandby()
	ci := f.a.rc.info
	local := newRemoteConn(&connInfo{base: &url.URL{Scheme: "https", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}, token: ci.token, fp: ci.fp})
	f.mu.Lock()
	f.sb, f.sbHandler = sb, sb.agentHandler()
	f.using = nil
	f.mu.Unlock()
	f.a.curRC.Store(local)
	why := "основной не отвечает с " + down.Format("15:04")
	if reason == "manual" {
		why = "включено вручную, " + why
	}
	f.setState("Этот компьютер работает как резервный сервер (" + why + ")")
	log.Printf("failover: этот компьютер стал резервным сервером (%s)", why)
	a := f.a
	a.mu.Lock()
	a.logLocked("critical", "", "Этот компьютер стал резервным сервером", "Основной сервер не отвечает с "+down.Format("02.01 15:04")+". Копия данных от "+p.Created.Local().Format("02.01 15:04"))
	sound := a.data.Settings.SoundEnabled && !a.soundOff
	a.mu.Unlock()
	if a.tray != nil {
		a.tray.Notify("Этот компьютер стал резервным сервером", "Основной сервер Zentrix CSL не отвечает с "+down.Format("15:04")+". Мониторинг клиентов и приём агентов — здесь до его восстановления", winapi.NotifyError)
	}
	if sound {
		winapi.PlayWav(soundAlarm)
	}
	sb.announceStandby()
	return nil
}

// newStandbyApp creates the server copy that works with the replica data.
func newStandbyApp(dir string, p *replicaPayload, info *standbyInfo) (*App, error) {
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "agent-cert.pem"), p.CertPEM, 0600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "agent-key.pem"), p.KeyPEM, 0600); err != nil {
		return nil, err
	}
	d := p.Data
	s := &d.Settings
	s.Role, s.RemoteServer, s.RemoteToken, s.RemoteFP, s.RemoteTokenEnc = "", "", "", "", ""
	s.AutoStart, s.AutoUpdate, s.DataBackupEnabled, s.WatchdogEnabled = false, false, false, false
	s.AgentListen, s.RemoteAllow = true, true
	fixSettings(s)
	a := newAppStruct(Options{DataDir: dir, Background: true}, dir, d)
	a.headless, a.soundOff, a.standby = true, true, info
	a.update.Current = version.Version
	for _, r := range p.Agents {
		if r != nil && r.ID != "" {
			a.agents[r.ID] = r
		}
	}
	a.resumable = map[string]*Incident{}
	a.resumeUntil = time.Now().Add(incidentResumeWindow)
	for _, in := range p.Incidents {
		if in.End == nil {
			t := p.Created
			if t.Before(in.Start) {
				t = in.Start
			}
			in.End = &t
			a.resumable[in.Key] = in
		}
	}
	a.incidents = p.Incidents
	if len(p.Lan) > 0 {
		json.Unmarshal(p.Lan, &a.lan)
	}
	if len(p.Routers) > 0 {
		json.Unmarshal(p.Routers, &a.routers)
	}
	if a.lan == nil {
		a.lan = map[string]*LanState{}
	}
	if a.routers == nil {
		a.routers = map[string]*RouterState{}
	}
	a.history = loadHistory(a.historyPath())
	if _, fp, err := loadOrCreateCert(dir); err == nil {
		a.certFP = fp
	}
	if err := saveData(dir, d); err != nil {
		return nil, err
	}
	return a, nil
}

// runStandby starts the services of a server (without GUI, tray, updates).
func (a *App) runStandby() {
	go a.saver()
	go a.monitorLoop()
	go a.alertLoop()
	go a.telegramLoop()
	go a.expiryLoop()
	go a.minuteLoop()
	go a.heartbeatLoop()
	go a.routerLoop()
}

func (a *App) stopStandbyApp() {
	a.Quit()
	a.saveAgents()
	a.saveIncidents()
	a.mu.RLock()
	saveData(a.dir, a.data)
	a.mu.RUnlock()
}

// announceStandby: the journal and Telegram of the standby server.
func (a *App) announceStandby() {
	a.mu.Lock()
	info := *a.standby
	how := "автоматически"
	if info.Reason == "manual" {
		how = "вручную"
	}
	a.logLocked("critical", "", "Резервный сервер включён: «"+info.Name+"»",
		fmt.Sprintf("Основной сервер не отвечает с %s. Роль сервера взял компьютер %s (%s). Копия данных от %s. Настройки и клиенты только для чтения до восстановления основного сервера.",
			info.MainDown.Format("02.01 15:04"), info.Host, how, info.ReplicaAt.Local().Format("02.01 15:04")))
	tg := a.data.Settings.TelegramEnabled
	a.mu.Unlock()
	if tg {
		go a.sendTelegram(fmt.Sprintf("⚠ <b>Основной сервер Zentrix CSL недоступен</b> (с %s)\nРоль сервера взял ПК «%s» (%s) — резервный сервер. Мониторинг продолжается.",
			info.MainDown.Format("15:04"), html.EscapeString(info.Name), html.EscapeString(info.Host)), nil, false)
	}
}

func (f *foWorkstation) standbyStep(now time.Time, nextPeers *time.Time) {
	f.mu.Lock()
	sb, mainOK, streak := f.sb, f.mainOK, f.mainStreak
	f.mu.Unlock()
	sb.mu.RLock()
	info := *sb.standby
	sb.mu.RUnlock()
	if info.Returning {
		if !now.Before(info.ReturnAt) {
			f.finishReturn()
		}
		return
	}
	if mainOK && streak >= 2 {
		f.beginReturn(nil, "")
		return
	}
	// two standby servers at once (they did not see each other): the one
	// further in the plan gives its data to the other and stops
	if now.Before(*nextPeers) {
		return
	}
	*nextPeers = now.Add(30 * time.Second)
	f.mu.Lock()
	myRank := 0
	if f.hello != nil {
		myRank = f.hello.Rank
	}
	f.mu.Unlock()
	for _, p := range f.queryPeers() {
		if p.st == nil || !p.st.Standby || p.st.Returning {
			continue
		}
		better := (p.st.Rank > 0 && (myRank <= 0 || p.st.Rank < myRank)) ||
			(p.st.Rank == myRank && p.st.StandbyFrom.Before(info.From))
		if better {
			f.beginReturn(p.conn, p.entry.Name)
			return
		}
	}
}

// beginReturn: agents are asked to go back, the data are sent a bit later.
// to == nil: to the main server, else to a better standby server.
func (f *foWorkstation) beginReturn(to *remoteConn, name string) {
	f.mu.Lock()
	sb := f.sb
	f.returnTo = to
	f.mu.Unlock()
	sb.mu.Lock()
	sb.standby.Returning = true
	sb.standby.ReturnAt = time.Now().Add(foReturnDelay)
	sb.standby.ReturnTo = name
	if to != nil {
		// the agents will find the other standby themselves
		sb.standby.ReturnAt = time.Now().Add(5 * time.Second)
	}
	msg := "Основной сервер снова отвечает: агенты возвращаются на него, через минуту данные будут переданы, резерв выключится"
	if to != nil {
		msg = "Обнаружен другой резервный сервер «" + name + "»: данные будут переданы ему"
	}
	sb.logLocked("ok", "", "Резервный сервер возвращает роль", msg)
	sb.mu.Unlock()
	f.setState(msg)
	if f.a.tray != nil {
		f.a.tray.Notify("Основной сервер Zentrix CSL восстановлен", msg, winapi.NotifyInfo)
	}
}

func (f *foWorkstation) finishReturn() {
	f.mu.Lock()
	sb, to := f.sb, f.returnTo
	f.mu.Unlock()
	target := f.a.rc
	if to != nil {
		target = to
	}
	host, _ := os.Hostname()
	hb := sb.buildHandback(host)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	json.NewEncoder(zw).Encode(hb)
	zw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	_, err := target.raw(ctx, "POST", "failover/return", buf.Bytes(), "")
	cancel()
	if err != nil {
		log.Printf("failover: передача данных основному серверу: %v", err)
		sb.mu.Lock()
		sb.standby.ReturnErr = err.Error()
		sb.standby.ReturnAt = time.Now().Add(30 * time.Second)
		if time.Since(sb.standby.From) > 0 && strings.Contains(err.Error(), "не отвечает") && to == nil {
			// the main server is gone again: keep working as the standby
			sb.standby.Returning, sb.standby.ReturnErr = false, ""
		}
		sb.mu.Unlock()
		f.setState("Не удалось передать данные: " + err.Error() + ". Повтор через 30 с")
		return
	}
	f.mu.Lock()
	f.sb, f.sbHandler, f.returnTo = nil, nil, nil
	f.mu.Unlock()
	sb.stopStandbyApp()
	if to != nil {
		f.mu.Lock()
		f.using, f.usingName, f.usingFails = to, sb.standby.ReturnTo, 0
		f.mu.Unlock()
		f.a.curRC.Store(to)
	} else {
		f.a.curRC.Store(nil)
	}
	f.setState("")
	msg := "Основной сервер восстановлен, резерв выключен"
	if to != nil {
		msg = "Роль сервера передана резервному серверу «" + sb.standby.ReturnTo + "»"
	}
	a := f.a
	a.mu.Lock()
	a.logLocked("ok", "", msg, fmt.Sprintf("Этот компьютер работал резервным сервером с %s по %s", sb.standby.From.Format("02.01 15:04"), time.Now().Format("15:04")))
	sound := a.soundAllowedLocked("") && a.data.Settings.SoundOnRecovery
	a.mu.Unlock()
	if a.tray != nil {
		a.tray.Notify(msg, "Данные, собранные за это время, переданы", winapi.NotifyInfo)
	}
	if sound {
		winapi.PlayWav(soundRecovery)
	}
	log.Printf("failover: %s", msg)
}

// buildHandback collects what happened while this copy was the standby.
func (a *App) buildHandback(host string) *handback {
	a.mu.RLock()
	defer a.mu.RUnlock()
	from := a.standby.From
	hb := &handback{Standby: a.standby.Name, Host: host, From: from, To: time.Now()}
	for _, in := range a.incidents {
		if in.Start.After(from.Add(-time.Minute)) || in.End == nil || in.End.After(from) {
			c := *in
			c.Comments = append([]Comment(nil), in.Comments...)
			hb.Incidents = append(hb.Incidents, &c)
		}
	}
	for _, e := range a.events {
		if !e.Time.Before(from) {
			hb.Events = append(hb.Events, e)
		}
	}
	for _, r := range a.agents {
		if r.LastSeen.After(from) {
			hb.Agents = append(hb.Agents, r)
		}
	}
	return hb
}

// ---------------------------------------------------------------- read-only standby

// standbyForbidden returns why a request is refused by the standby server:
// the settings and the clients are changed only on the main server (they
// would be lost when it comes back).
func (a *App) standbyForbidden(p, method string) string {
	if a.standby == nil || method == "GET" {
		return ""
	}
	switch {
	case p == "settings", p == "clients", strings.HasPrefix(p, "clients/") && !strings.HasSuffix(p, "/pause"),
		strings.HasPrefix(p, "transfer/"), strings.HasPrefix(p, "remote"), p == "update/install",
		strings.HasPrefix(p, "agents/") && (method == "DELETE" || strings.HasSuffix(p, "/assign")),
		strings.HasPrefix(p, "backups"):
		return "сейчас работает резервный сервер: настройки и список клиентов меняются только на основном сервере (когда он восстановится). Подтверждения, комментарии, проверки и команды доступны"
	}
	return ""
}

// ---------------------------------------------------------------- API of the workstation

// failoverLocalView is shown on the workstation (Settings, the banner).
func (f *foWorkstation) view() map[string]interface{} {
	s := f.a.Settings()
	f.mu.Lock()
	defer f.mu.Unlock()
	v := map[string]interface{}{
		"standbyOff": s.StandbyOff, "state": f.state, "stateAt": f.stateAt,
		"helloAt": f.helloAt, "helloErr": f.helloErr, "replicaAt": f.replicaAt, "replicaOk": f.replicaOK, "replicaErr": f.replErr,
		"listening": f.srv != nil, "port": f.port, "listenErr": f.listenErr,
		"hostsOk": f.hostsOK, "hostsTotal": f.hostsTotal, "hostsMs": f.hostsMs, "hostsAt": f.hostsAt,
		"mainOk": f.mainOK, "mainOkAt": f.mainOKAt, "mainDown": f.mainDown, "mainErr": f.mainErr,
		"peers": f.peers, "usingName": f.usingName, "active": f.sb != nil,
	}
	if f.hello != nil {
		v["enabled"], v["rank"], v["notWhy"], v["plan"], v["why"], v["afterSec"] = f.hello.Enabled, f.hello.Rank, f.hello.NotWhy, f.hello.Plan, f.hello.Why, f.hello.AfterSec
	}
	if f.sb != nil {
		f.sb.mu.RLock()
		info := *f.sb.standby
		agents := 0
		for _, r := range f.sb.agents {
			if !r.isVirtual() && r.LastSeen.After(info.From) {
				agents++
			}
		}
		f.sb.mu.RUnlock()
		v["standby"], v["standbyAgents"] = info, agents
	}
	return v
}

func (a *App) apiLocalFailover(w http.ResponseWriter, r *http.Request, sub string) {
	f := a.fo
	if f == nil {
		writeErr(w, 400, "резервный сервер настраивается на рабочих местах: этот компьютер — сервер")
		return
	}
	switch {
	case sub == "" && r.Method == "GET":
		writeJSON(w, f.view())
	case sub == "prefs" && r.Method == "POST":
		var req struct {
			StandbyOff bool `json:"standbyOff"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		a.mu.Lock()
		a.data.Settings.StandbyOff = req.StandbyOff
		a.mu.Unlock()
		a.requestSave()
		if req.StandbyOff {
			f.closeListener()
		}
		go f.doHello()
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "takeover" && r.Method == "POST":
		f.mu.Lock()
		mainOK, active := f.mainOK && time.Since(f.mainOKAt) < 30*time.Second, f.sb != nil
		f.mu.Unlock()
		if active {
			writeErr(w, 400, "этот компьютер уже работает как резервный сервер")
			return
		}
		if mainOK {
			writeErr(w, 400, "основной сервер отвечает — стать сервером можно, только когда он недоступен")
			return
		}
		if a.Settings().StandbyOff {
			writeErr(w, 400, "резервный режим выключен на этом рабочем месте")
			return
		}
		if err := f.becomeStandby("manual"); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "release" && r.Method == "POST":
		f.mu.Lock()
		active, mainOK := f.sb != nil, f.mainOK
		f.mu.Unlock()
		if !active {
			writeErr(w, 400, "этот компьютер не работает как резервный сервер")
			return
		}
		if !mainOK {
			writeErr(w, 400, "основной сервер всё ещё не отвечает — если выключить резерв, мониторинг остановится. Сначала восстановите основной сервер")
			return
		}
		f.beginReturn(nil, "")
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "replica" && r.Method == "POST":
		if err := f.fetchReplica(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		f.doHello()
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "firewall" && r.Method == "POST":
		f.mu.Lock()
		port := f.port
		f.mu.Unlock()
		if port <= 0 {
			port = 8766
		}
		if err := openFirewall(port, false, 0); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 404, "not found")
	}
}
