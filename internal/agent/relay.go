package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// The main agent (1.0.29). The administrator makes one agent of a client the
// main one («Главный агент» on its page in Zentrix CSL). It then listens on a
// LAN port (DefaultRelayPort) with TLS and its own certificate, and the agents
// of the other computers of the network report to it instead of Zentrix CSL:
//
//   - a report is accepted only with the key of this agent's client (the same
//     key the main agent uses) and only from a local-network address; it is
//     passed to Zentrix CSL unchanged, over the pinned TLS channel of the main
//     agent, with the address of the sender (X-ZentrixCSL-Relay-Peer) and the
//     identity of the main agent (X-ZentrixCSL-Relay). Zentrix CSL's answer
//     (settings, commands) goes back unchanged;
//   - the agents behind it pin the certificate of the main agent (its
//     fingerprint is shown in Zentrix CSL and passed with /FP at install), so
//     their remote commands keep working (CommandsAllowed needs TLS);
//   - updates: an agent without internet takes the release files through the
//     main agent (RelayLatestPath, RelayAssetPath). Only the agent files of
//     the latest release are passed; SHA256SUMS.txt is still verified by the
//     release signature and every file by its checksum on the agent itself,
//     so a main agent cannot slip in a file of its own.
//
// Only the main agent needs a connection to Zentrix CSL.

// DefaultRelayPort is the LAN port of a main agent.
const DefaultRelayPort = 8767

const (
	relayMaxBody    = 10 << 20 // a gzip report (Zentrix CSL's own limit)
	relayMaxReply   = 4 << 20
	relayConcurrent = 8
	relayDownloads  = 2
	relayMaxPeers   = 500
)

type relay struct {
	mid string // MachineID of this agent

	mu         sync.Mutex
	cfg        *Config
	port       int
	srv        *http.Server
	fp         string
	err        string
	peers      map[string]*report.RelayPeer
	forwarded  int64
	rejected   int64
	updates    int64
	lastReject string
	rejLogged  time.Time
	cl         *http.Client
	clFor      string
	rel        *updater.Release
	relAt      time.Time
	relErr     error               // the last failure of GitHub: the next tries go to Zentrix CSL at once
	relErrAt   time.Time           // (relErrFor, 1.0.297)
	nets       []report.NetProfile // network profiles of the adapters (netsEvery)
	netsAt     time.Time
	netsBusy   bool
	// the local console (console_bridge.go): the last reports of the agents
	// behind this one and the console commands that left the queue
	details map[string]*ConsolePeer
	full    map[string]*PeerDetail // the full picture (console-peers.json)
	fullRev int64
	local   map[string]*ConsoleCmdState
	cmdMu   sync.Mutex // taking console-cmd-*.json files

	sem chan struct{}
	dl  chan struct{}
}

func newRelay(machineID string) *relay {
	return &relay{mid: machineID, peers: map[string]*report.RelayPeer{},
		sem: make(chan struct{}, relayConcurrent), dl: make(chan struct{}, relayDownloads)}
}

// setConfig: the current configuration of the agent (reloaded every report).
func (r *relay) setConfig(c *Config) {
	r.mu.Lock()
	r.cfg = c
	r.mu.Unlock()
}

// apply starts, moves or stops the listener (port 0 = not a main agent).
func (r *relay) apply(port int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if port == r.port && (r.srv != nil || port == 0) {
		return
	}
	if r.srv != nil {
		r.srv.Close()
		r.srv = nil
		log.Printf("Главный агент: приём отчётов других агентов на порту %d остановлен", r.port)
		if port <= 0 {
			closeRelayFirewall()
		}
	}
	r.port, r.err, r.fp = port, "", ""
	if port <= 0 {
		return
	}
	cert, fp, err := relayCert(Dir())
	if err != nil {
		r.err = "сертификат: " + err.Error()
		log.Printf("Главный агент: %s", r.err)
		return
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		r.err = fmt.Sprintf("порт %d занят или недоступен: %v", port, err)
		log.Printf("Главный агент: %s", r.err)
		return
	}
	if msg := openRelayFirewall(port); msg != "" {
		log.Printf("Главный агент: брандмауэр: %s", msg)
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(r.serve),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      20 * time.Minute, // update files to slow computers
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // TLS noise of scanners
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	r.srv, r.fp = srv, fp
	go func() {
		if err := srv.Serve(tls.NewListener(ln, srv.TLSConfig)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			r.mu.Lock()
			if r.srv == srv {
				r.err = err.Error()
			}
			r.mu.Unlock()
		}
	}()
	log.Printf("Главный агент: приём отчётов агентов локальной сети на порту %d (TLS, отпечаток %s…)", port, fp[:12])
}

// netsEvery: how often the main agent reads the network profiles.
const netsEvery = 10 * time.Minute

// netProfilesPS lists the adapters with their network profile and IPv4
// addresses (Get-NetConnectionProfile: Windows 8 / Server 2012 and newer;
// older systems print nothing).
const netProfilesPS = `$ErrorActionPreference='SilentlyContinue'
if (Get-Command Get-NetConnectionProfile) {
  foreach ($p in Get-NetConnectionProfile) {
    $a = @(Get-NetIPAddress -InterfaceIndex $p.InterfaceIndex -AddressFamily IPv4 | ForEach-Object { $_.IPAddress + '/' + $_.PrefixLength }) -join ','
    'NP|' + $p.InterfaceAlias + '|' + $p.NetworkCategory + '|' + $a
  }
}`

// parseNetProfiles reads the lines «NP|alias|category|ip/prefix,…».
func parseNetProfiles(out string) []report.NetProfile {
	var list []report.NetProfile
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "NP|") {
			continue
		}
		f := strings.Split(ln, "|")
		if len(f) < 4 {
			continue
		}
		n := len(f)
		p := report.NetProfile{Alias: strings.Join(f[1:n-2], "|"), Category: strings.TrimSpace(f[n-2]), Addrs: []string{}}
		for _, a := range strings.Split(f[n-1], ",") {
			if ip, _, err := net.ParseCIDR(strings.TrimSpace(a)); err == nil && ip.To4() != nil {
				p.Addrs = append(p.Addrs, strings.TrimSpace(a))
			}
		}
		if len(p.Alias) > 128 || p.Category == "" || len(list) >= 32 {
			continue
		}
		list = append(list, p)
	}
	return list
}

// state is sent with every report of the main agent.
func (r *relay) state() *report.RelayState {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.port <= 0 {
		return nil
	}
	st := &report.RelayState{Port: r.port, Listening: r.srv != nil, Fingerprint: r.fp, Err: r.err,
		Forwarded: r.forwarded, Rejected: r.rejected, LastReject: r.lastReject, Updates: r.updates, Peers: []report.RelayPeer{},
		Nets: r.nets}
	if r.cfg != nil {
		st.Keys = len(r.cfg.RelayKeys)
	}
	if !r.netsBusy && time.Since(r.netsAt) > netsEvery {
		// the profiles come from PowerShell: in the background, sent with a later report
		r.netsBusy = true
		go func() {
			n := relayNetProfiles()
			r.mu.Lock()
			r.nets, r.netsAt, r.netsBusy = n, time.Now(), false
			r.mu.Unlock()
		}()
	}
	for _, p := range r.peers {
		if time.Since(p.LastSeen) < 7*24*time.Hour {
			st.Peers = append(st.Peers, *p)
		}
	}
	sort.Slice(st.Peers, func(i, j int) bool { return st.Peers[i].IP < st.Peers[j].IP })
	return st
}

func (r *relay) serve(w http.ResponseWriter, req *http.Request) {
	host, _, _ := net.SplitHostPort(req.RemoteAddr)
	ip := net.ParseIP(host)
	if !lanPeer(ip) {
		r.reject(host, "адрес не из локальной сети")
		http.Error(w, "forbidden", 403)
		return
	}
	switch {
	case req.URL.Path == "/api/v1/ping" || req.URL.Path == "/api/failover/ping":
		writeRelayJSON(w, 200, map[string]interface{}{"service": "Zentrix CSL", "version": version.Version, "relay": true})
	case req.URL.Path == "/api/v1/report":
		r.forward(w, req, ip.String())
	// лёгкая сборка (light_on.go): своей связи с GitHub у неё нет — файлы
	// релиза (обновления агентов сети, в том числе Linux) она берёт у
	// Zentrix CSL по своему защищённому каналу (зеркало релиза, 1.0.297);
	// установщики WPI не раздаёт
	case Light && (req.URL.Path == updater.RelayLatestPath || strings.HasPrefix(req.URL.Path, updater.RelayAssetPath)) && req.Method == "GET":
		r.viaServer(w, req, req.URL.Path)
	case !Light && req.URL.Path == updater.RelayLatestPath && req.Method == "GET":
		r.latest(w, req)
	case !Light && strings.HasPrefix(req.URL.Path, updater.RelayAssetPath) && req.Method == "GET":
		r.asset(w, req, strings.TrimPrefix(req.URL.Path, updater.RelayAssetPath))
	case !Light && strings.HasPrefix(req.URL.Path, "/api/v1/wpi/file/") && req.Method == "GET":
		// Установщик из папки WPI (1.0.172): гейт как у отчётов — LAN + ключ
		// клиента; файл отдаёт serveWPIFile (wpi.go), только базовое имя.
		if !r.keyOK(req) {
			r.rejectSlow(w, ip.String(), "релей: неверный ключ")
			return
		}
		serveWPIFile(w, strings.TrimPrefix(req.URL.Path, "/api/v1/wpi/file/"))
	default:
		http.NotFound(w, req)
	}
}

func (r *relay) reject(ip, why string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rejected++
	r.lastReject = time.Now().Format("02.01 15:04") + " " + ip + ": " + why
	if time.Since(r.rejLogged) > time.Minute {
		r.rejLogged = time.Now()
		log.Printf("Главный агент: отклонён запрос с %s: %s", ip, why)
	}
}

func (r *relay) current() *Config {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg
}

// client: the pinned TLS client of this agent to Zentrix CSL (reused).
func (r *relay) client(c *Config) *http.Client {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := c.Server + "|" + c.Fingerprint
	if r.cl == nil || r.clFor != k {
		r.cl, r.clFor = c.httpClient(), k
	}
	return r.cl
}

// keyOK — Bearer-ключ клиента (как в forward): файлы папки WPI отдаём только
// агенту, зарегистрированному на этом клиенте, и только из локальной сети.
func (r *relay) keyOK(req *http.Request) bool {
	return r.current().relayKeyOK(strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "))
}

// relayKeyOK: the key of an agent behind this main agent — its own key, or
// one of the keys Zentrix CSL named for it (RelayKeys: the client's key and
// the common key, 1.0.296). Before, only its own key passed: a main agent
// with the common key refused the client's key with 403, though Zentrix CSL
// accepts it. Zentrix CSL checks every forwarded report itself anyway.
func (c *Config) relayKeyOK(key string) bool {
	if c == nil || key == "" {
		return false
	}
	ok := c.Key != "" && subtle.ConstantTimeCompare([]byte(key), []byte(c.Key)) == 1
	h := []byte(report.RelayKeyHash(key))
	for _, k := range c.RelayKeys {
		if subtle.ConstantTimeCompare(h, []byte(k)) == 1 {
			ok = true
		}
	}
	return ok
}

// cleanRelayKeys: Reply.RelayKeys as stored in the config — 64 hex digits
// each, at most 8, no duplicates.
func cleanRelayKeys(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range in {
		k = strings.ToLower(strings.TrimSpace(k))
		if len(k) != 64 || seen[k] || len(out) >= 8 {
			continue
		}
		if _, err := hex.DecodeString(k); err != nil {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

func sameKeys(a, b []string) bool {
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

// rejectSlow — отказ + пауза по времени: частые неверные ключи на раздаче
// файлов топим по времени (как forward), чтобы не было перебора.
func (r *relay) rejectSlow(w http.ResponseWriter, ip, what string) {
	r.reject(ip, what)
	if pip := net.ParseIP(ip); pip != nil && (pip.IsPrivate() || pip.IsLoopback()) {
		time.Sleep(2 * time.Second) // slow down key guessing (as in forward)
	}
	http.Error(w, "forbidden", http.StatusForbidden)
}

func (r *relay) forward(w http.ResponseWriter, req *http.Request, ip string) {
	if req.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}
	c := r.current()
	if !c.relayKeyOK(strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")) {
		r.reject(ip, "неверный ключ агента")
		time.Sleep(time.Second) // slow down key guessing
		msg := "неверный ключ агента: главный агент принимает ключ своего клиента"
		if c == nil || len(c.RelayKeys) == 0 {
			// агент до 1.0.296 или ещё не получил список ключей от Zentrix CSL:
			// пропускает только тот ключ, с которым установлен сам
			msg += " (именно тот, с которым установлен сам главный агент: ключ клиента или общий ключ — обновите главного агента до 1.0.296, и он примет оба)"
		} else {
			msg += " или общий ключ"
		}
		writeRelayJSON(w, 403, map[string]string{"error": msg})
		return
	}
	if enc := req.Header.Get("Content-Encoding"); enc != "" && enc != "gzip" {
		writeRelayJSON(w, 415, map[string]string{"error": "unsupported encoding"})
		return
	}
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	default:
		writeRelayJSON(w, 503, map[string]string{"error": "главный агент занят, повтор позже"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, relayMaxBody+1))
	if err != nil {
		writeRelayJSON(w, 400, map[string]string{"error": "отчёт не получен: " + err.Error()})
		return
	}
	if len(body) > relayMaxBody {
		writeRelayJSON(w, 413, map[string]string{"error": "отчёт слишком большой"})
		return
	}
	r.notePeerReport(ip, body, req.Header.Get("Content-Encoding") == "gzip")
	targets := []string{NormalizeServer(c.Server)}
	if strings.HasPrefix(targets[0], "https://") && c.Fingerprint != "" {
		targets = append(targets, c.Failover...) // standby servers: only with the pinned certificate
	}
	cl := r.client(c)
	var lastErr error
	for _, base := range targets {
		status, reply, err := r.post(req.Context(), cl, NormalizeServer(base), req, body, ip)
		if err != nil {
			lastErr = err
			continue
		}
		r.peerSeen(ip, status, reply)
		if status == 200 {
			if !Light { // лёгкая сборка: локальной консоли и команд нет
				reply = r.consoleCommands(ip, reply) // commands from the local console
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write(reply)
		return
	}
	msg := "главный агент не смог передать отчёт в Zentrix CSL"
	if lastErr != nil {
		msg += ": " + lastErr.Error()
	}
	r.peerFailed(ip, msg)
	writeRelayJSON(w, 502, map[string]string{"error": msg})
}

func (r *relay) post(ctx context.Context, cl *http.Client, base string, in *http.Request, body []byte, ip string) (int, []byte, error) {
	if base == "" {
		return 0, nil, errors.New("адрес Zentrix CSL не настроен")
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/api/v1/report", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if enc := in.Header.Get("Content-Encoding"); enc != "" {
		req.Header.Set("Content-Encoding", enc)
	}
	req.Header.Set("Authorization", in.Header.Get("Authorization"))
	ua := in.Header.Get("User-Agent")
	if len(ua) > 100 {
		ua = ua[:100]
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("X-ZentrixCSL-Relay", r.mid)
	req.Header.Set("X-ZentrixCSL-Relay-Peer", ip)
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, relayMaxReply))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, b, nil
}

func (r *relay) peer(ip string) *report.RelayPeer {
	p := r.peers[ip]
	if p == nil {
		if len(r.peers) >= relayMaxPeers {
			var old string
			for k, v := range r.peers {
				if old == "" || v.LastSeen.Before(r.peers[old].LastSeen) {
					old = k
				}
			}
			delete(r.peers, old)
		}
		p = &report.RelayPeer{IP: ip}
		r.peers[ip] = p
	}
	return p
}

func (r *relay) peerSeen(ip string, status int, reply []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.peer(ip)
	p.LastSeen = time.Now().UTC()
	if d := r.details[ip]; d != nil {
		p.Host, p.Version = d.Host, d.Version
	}
	if status == 200 {
		r.forwarded++
		p.Reports++
		p.LastErr = ""
		return
	}
	var e struct {
		Error string `json:"error"`
	}
	json.Unmarshal(reply, &e)
	p.LastErr = fmt.Sprintf("Zentrix CSL ответил %d: %s", status, trimStr(e.Error, 200))
}

func (r *relay) peerFailed(ip, msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.peer(ip)
	p.LastSeen = time.Now().UTC()
	p.LastErr = trimStr(msg, 300)
}

// relayAsset: the release files passed to the agents behind a main agent.
func relayAsset(name string) bool { return updater.AgentAsset(name) }

// relErrFor: after a failure of GitHub the main agent takes the release
// from Zentrix CSL for this long without asking GitHub again (every file
// of an update would otherwise wait for the GitHub timeout first).
const relErrFor = 5 * time.Minute

func (r *relay) release(ctx context.Context) (*updater.Release, error) {
	r.mu.Lock()
	rel, at, lastErr, errAt := r.rel, r.relAt, r.relErr, r.relErrAt
	r.mu.Unlock()
	if rel != nil && time.Since(at) < 10*time.Minute {
		return rel, nil
	}
	if lastErr != nil && time.Since(errAt) < relErrFor {
		return nil, lastErr
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	rel, err := updater.Latest(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.relErr, r.relErrAt = err, time.Now()
		return nil, err
	}
	r.rel, r.relAt, r.relErr = rel, time.Now(), nil
	return rel, nil
}

func (r *relay) latest(w http.ResponseWriter, req *http.Request) {
	rel, err := r.release(req.Context())
	if err != nil {
		// нет связи с GitHub у главного агента: файлы релиза — у Zentrix CSL
		// (зеркало релиза на порту агентов, 1.0.297)
		r.viaServer(w, req, updater.RelayLatestPath)
		return
	}
	out := *rel
	out.Body, out.Assets = "", []updater.Asset{}
	for _, a := range rel.Assets {
		if relayAsset(a.Name) {
			out.Assets = append(out.Assets, updater.Asset{Name: a.Name, URL: updater.RelayAssetPath + a.Name, Size: a.Size})
		}
	}
	writeRelayJSON(w, 200, out)
}

func (r *relay) asset(w http.ResponseWriter, req *http.Request, name string) {
	if !relayAsset(name) {
		http.NotFound(w, req)
		return
	}
	rel, err := r.release(req.Context())
	if err != nil {
		r.viaServer(w, req, updater.RelayAssetPath+name) // нет GitHub — у Zentrix CSL
		return
	}
	var a *updater.Asset
	for i := range rel.Assets {
		if rel.Assets[i].Name == name {
			a = &rel.Assets[i]
		}
	}
	if a == nil {
		http.NotFound(w, req)
		return
	}
	select {
	case r.dl <- struct{}{}:
		defer func() { <-r.dl }()
	default:
		writeRelayJSON(w, 503, map[string]string{"error": "главный агент уже передаёт обновления, повтор позже"})
		return
	}
	resp, err := updater.Fetch(req.Context(), a)
	if err != nil {
		writeRelayJSON(w, 502, map[string]string{"error": "главный агент: " + err.Error()})
		return
	}
	defer resp.Body.Close()
	if resp.ContentLength > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err := io.Copy(w, io.LimitReader(resp.Body, 512<<20)); err == nil && strings.HasSuffix(strings.ToLower(name), ".exe") {
		r.mu.Lock()
		r.updates++
		r.mu.Unlock()
	}
}

// viaServer passes a release file from Zentrix CSL (its release mirror on
// the agent port, 1.0.297) to an agent of the network: the light main agent
// always (it has no access to GitHub of its own), the full one when GitHub
// does not answer. Only over the pinned TLS channel of this agent and with
// its own key; only the agent files (relayAsset). The agent behind checks
// the signature of SHA256SUMS.txt and the checksum of every file itself, so
// neither the main agent nor Zentrix CSL can slip in a file of their own.
// Nothing is written to disk here: the file is streamed.
func (r *relay) viaServer(w http.ResponseWriter, req *http.Request, path string) {
	c := r.current()
	if c == nil || c.Key == "" || !strings.HasPrefix(NormalizeServer(c.Server), "https://") || c.Fingerprint == "" {
		writeRelayJSON(w, 502, map[string]string{"error": "главный агент: нет защищённой связи с Zentrix CSL (https с закреплённым сертификатом) — файлы обновлений не передаются"})
		return
	}
	limit := int64(8 << 20)
	isAsset := path != updater.RelayLatestPath
	name := strings.TrimPrefix(path, updater.RelayAssetPath)
	if isAsset {
		if !strings.HasPrefix(path, updater.RelayAssetPath) || !relayAsset(name) {
			http.NotFound(w, req)
			return
		}
		limit = 512 << 20
		select {
		case r.dl <- struct{}{}:
			defer func() { <-r.dl }()
		default:
			writeRelayJSON(w, 503, map[string]string{"error": "главный агент уже передаёт обновления, повтор позже"})
			return
		}
	}
	ctx, cancel := context.WithTimeout(req.Context(), 15*time.Minute)
	defer cancel()
	out, err := http.NewRequestWithContext(ctx, "GET", NormalizeServer(c.Server)+path, nil)
	if err != nil {
		writeRelayJSON(w, 502, map[string]string{"error": "главный агент: " + err.Error()})
		return
	}
	out.Header.Set("Authorization", "Bearer "+c.Key)
	out.Header.Set("User-Agent", "ZentrixCSL-Agent/"+version.Version)
	cl := *r.client(c) // the pinned client; a large file takes longer than its timeout
	cl.Timeout = 0
	resp, err := cl.Do(out)
	if err != nil {
		writeRelayJSON(w, 502, map[string]string{"error": "главный агент: нет связи с Zentrix CSL: " + err.Error()})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var e struct {
			Error string `json:"error"`
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		json.Unmarshal(b, &e)
		mirror := resp.Header.Get(updater.MirrorHeader) != ""
		msg := fmt.Sprintf("главный агент: Zentrix CSL ответил %d", resp.StatusCode)
		if !mirror {
			msg += " — Zentrix CSL до 1.0.297 не раздаёт файлы релиза агентам: обновите Zentrix CSL"
		} else if e.Error != "" {
			msg += ": " + trimStr(e.Error, 300)
		}
		status := http.StatusBadGateway
		if resp.StatusCode == 404 && mirror {
			status = 404 // the file is not in the release
		}
		writeRelayJSON(w, status, map[string]string{"error": msg})
		return
	}
	if resp.ContentLength > limit {
		writeRelayJSON(w, 502, map[string]string{"error": "главный агент: файл от Zentrix CSL слишком большой"})
		return
	}
	if resp.ContentLength > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	if isAsset {
		w.Header().Set("Content-Type", "application/octet-stream")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	n := strings.ToLower(name)
	if _, err := io.Copy(w, io.LimitReader(resp.Body, limit)); err == nil && isAsset && (strings.HasSuffix(n, ".exe") || strings.HasSuffix(n, ".tar.gz")) {
		r.mu.Lock()
		r.updates++
		r.mu.Unlock()
	}
}

// lanPeer: private, link-local and loopback addresses, and the subnets of the
// network adapters of this computer (a LAN with public addresses).
func lanPeer(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.Contains(ip) {
			if ones, bits := n.Mask.Size(); bits-ones <= 16 { // not a /0…/15 route
				return true
			}
		}
	}
	return false
}

func writeRelayJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func trimStr(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// relayCert: the self-signed certificate of the main agent (kept in the
// protected data folder of the agent) and its SHA-256 fingerprint.
func relayCert(dir string) (tls.Certificate, string, error) {
	certPath, keyPath := filepath.Join(dir, "relay-cert.pem"), filepath.Join(dir, "relay-key.pem")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		sum := sha256.Sum256(cert.Certificate[0])
		return cert, hex.EncodeToString(sum[:]), nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Zentrix CSL main agent"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(30, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	if err := writeNew(keyPath, keyPEM); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := writeNew(certPath, certPEM); err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	return cert, hex.EncodeToString(sum[:]), nil
}
