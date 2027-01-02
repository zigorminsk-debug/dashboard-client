package admin

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	maxComplianceAssets = 500
	maxNetworkDevices   = 100
	maxNetworkLogs      = 2000
	maxSyslogMessage    = 4096
	maxSyslogPerSecond  = 120
	// maxSyslogGlobalPerSecond: all sources together
	maxSyslogGlobalPerSecond = 2000
	// maxSyslogConns: simultaneous TCP + TLS Syslog connections
	maxSyslogConns = 256
)

type ComplianceAsset struct {
	ID                string    `json:"id"`
	Category          string    `json:"category"`
	Name              string    `json:"name"`
	Manufacturer      string    `json:"manufacturer,omitempty"`
	Version           string    `json:"version,omitempty"`
	CertificateNumber string    `json:"certificateNumber,omitempty"`
	CertificateExpiry string    `json:"certificateExpiry,omitempty"`
	Scope             string    `json:"scope,omitempty"`
	Status            string    `json:"status"`
	DocumentURL       string    `json:"documentUrl,omitempty"`
	Notes             string    `json:"notes,omitempty"`
	UpdatedAt         time.Time `json:"updatedAt"`
}

type NetworkDevice struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Address   string    `json:"address"`
	Model     string    `json:"model,omitempty"`
	Version   string    `json:"version,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

type syslogRateWindow struct {
	Start time.Time
	Count int
}

type NetworkLog struct {
	ReceivedAt time.Time `json:"receivedAt"`
	DeviceID   string    `json:"deviceId"`
	SourceIP   string    `json:"sourceIp"`
	Message    string    `json:"message"`
	Protocol   string    `json:"protocol,omitempty"`
	Facility   int       `json:"facility,omitempty"`
	Severity   int       `json:"severity,omitempty"`
	Previous   string    `json:"previousHash,omitempty"`
	Hash       string    `json:"hash"`
}

func cleanComplianceText(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\x00", ""), "\r", " "))
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func (a *App) apiClientNetworkAudit(w http.ResponseWriter, clientID string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	c := a.clientByIDLocked(clientID)
	if c == nil {
		writeErr(w, http.StatusNotFound, "клиент не найден")
		return
	}
	assets := make([]map[string]interface{}, 0, len(c.ComplianceAssets))
	for _, x := range c.ComplianceAssets {
		assets = append(assets, map[string]interface{}{
			"id": x.ID, "category": x.Category, "name": x.Name, "manufacturer": x.Manufacturer,
			"version": x.Version, "certificateNumber": x.CertificateNumber, "certificateExpiry": x.CertificateExpiry,
			"scope": x.Scope, "status": x.Status, "documentUrl": x.DocumentURL, "notes": x.Notes,
			"updatedAt": x.UpdatedAt, "certificateCheck": x.certificateState(time.Now()),
		})
	}
	devices := append([]NetworkDevice{}, c.NetworkDevices...)
	logs := append([]NetworkLog{}, a.netLogsForLocked(c.ID)...)
	routers := make([]map[string]interface{}, 0)
	for _, h := range c.Hosts {
		if h == nil || !h.Cfg || h.Conn == "agent" || (h.CfgType != "" && h.CfgType != "mikrotik") {
			continue
		}
		item := map[string]interface{}{"hostId": h.ID, "name": h.Name, "address": h.Address, "cfgType": "mikrotik"}
		if rs := a.routers[h.ID]; rs != nil {
			if !rs.LastBackup.IsZero() {
				item["lastBackup"] = rs.LastBackup
			}
			if rs.BackupError != "" {
				item["backupError"] = rs.BackupError
			}
			item["configVersions"] = len(rs.Versions)
			if rs.Info != nil {
				item["model"] = rs.Info.Model
				item["version"] = rs.Info.Version
				if !rs.Info.At.IsZero() {
					item["lastSeen"] = rs.Info.At
				}
				if rs.Info.Error != "" {
					item["error"] = rs.Info.Error
				}
			}
		}
		routers = append(routers, item)
	}
	writeJSON(w, map[string]interface{}{
		"clientId": c.ID, "assets": assets, "networkDevices": devices, "networkLogs": logs, "routers": routers,
		"syslog": map[string]interface{}{"enabled": a.syslogAddr != "" || a.syslogTCPAddr != "" || a.syslogTLSAddr != "", "listen": a.syslogAddr, "tcpListen": a.syslogTCPAddr, "tlsListen": a.syslogTLSAddr, "transport": "UDP/TCP/TLS", "authentication": "TLS listener requires a trusted client certificate; UDP/TCP use source IP only"},
	})
}

func (a *App) clientByIDLocked(id string) *Client {
	for _, c := range a.data.Clients {
		if c != nil && c.ID == id {
			return c
		}
	}
	return nil
}

func (a *App) apiClientNetworkDevice(w http.ResponseWriter, r *http.Request, clientID string, deviceID string) {
	if r.Header.Get("X-NM-Role") == "view" && r.Method != http.MethodGet {
		writeErr(w, http.StatusForbidden, "недостаточно прав")
		return
	}
	if r.Method == http.MethodDelete {
		a.mu.Lock()
		c := a.clientByIDLocked(clientID)
		if c == nil {
			a.mu.Unlock()
			writeErr(w, 404, "клиент не найден")
			return
		}
		found := false
		out := c.NetworkDevices[:0]
		for _, d := range c.NetworkDevices {
			if d.ID == deviceID {
				found = true
				continue
			}
			out = append(out, d)
		}
		c.NetworkDevices = out
		a.mu.Unlock()
		if !found {
			writeErr(w, 404, "устройство не найдено")
			return
		}
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, 405, "метод не поддерживается")
		return
	}
	var d NetworkDevice
	if err := readJSON(r, &d); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	d.Name, d.Kind, d.Address = cleanComplianceText(d.Name, 120), strings.ToLower(cleanComplianceText(d.Kind, 32)), strings.TrimSpace(d.Address)
	d.Model, d.Version, d.Notes = cleanComplianceText(d.Model, 120), cleanComplianceText(d.Version, 80), cleanComplianceText(d.Notes, 500)
	ip := net.ParseIP(d.Address)
	if d.Name == "" || ip == nil {
		writeErr(w, 400, "укажите имя устройства и точный IP-адрес")
		return
	}
	if d.Kind == "" {
		d.Kind = "firewall"
	}
	switch d.Kind {
	case "mikrotik", "firewall", "router", "switch", "nas", "camera", "nvr", "ip_pbx", "ip_phone", "server", "pc", "other", "ups", "printer", "esxi", "bmc", "hyperv", "vm":
	default:
		writeErr(w, 400, "неподдерживаемый тип Syslog-устройства")
		return
	}
	d.Address = ip.String()
	d.ID, d.CreatedAt = newID(), time.Now().UTC()
	a.mu.Lock()
	c := a.clientByIDLocked(clientID)
	if c == nil {
		a.mu.Unlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	for _, owner := range a.data.Clients {
		if owner == nil {
			continue
		}
		for _, old := range owner.NetworkDevices {
			if old.Address == d.Address {
				a.mu.Unlock()
				writeErr(w, 409, "этот IP уже зарегистрирован у другого устройства/клиента; для сопоставления Syslog нужен уникальный адрес источника")
				return
			}
		}
		for _, host := range owner.Hosts {
			if host == nil {
				continue
			}
			addr := strings.TrimSpace(host.Address)
			if parsed, _, err := net.SplitHostPort(addr); err == nil {
				addr = parsed
			}
			if parsed := net.ParseIP(addr); parsed != nil && parsed.Equal(ip) {
				a.mu.Unlock()
				writeErr(w, 409, "этот IP уже указан в карточке оборудования; Syslog будет автоматически привязан к этой карточке")
				return
			}
		}
	}
	if len(c.NetworkDevices) >= maxNetworkDevices {
		a.mu.Unlock()
		writeErr(w, 400, "достигнут лимит сетевых устройств")
		return
	}
	c.NetworkDevices = append(c.NetworkDevices, d)
	a.mu.Unlock()
	a.requestSave()
	writeJSON(w, map[string]interface{}{"ok": true, "device": d})
}

func (a *App) apiClientComplianceAsset(w http.ResponseWriter, r *http.Request, clientID, assetID string) {
	if r.Header.Get("X-NM-Role") == "view" && r.Method != http.MethodGet {
		writeErr(w, http.StatusForbidden, "недостаточно прав")
		return
	}
	if r.Method == http.MethodDelete {
		a.mu.Lock()
		c := a.clientByIDLocked(clientID)
		if c == nil {
			a.mu.Unlock()
			writeErr(w, 404, "клиент не найден")
			return
		}
		found := false
		out := c.ComplianceAssets[:0]
		for _, x := range c.ComplianceAssets {
			if x.ID == assetID {
				found = true
				continue
			}
			out = append(out, x)
		}
		c.ComplianceAssets = out
		a.mu.Unlock()
		if !found {
			writeErr(w, 404, "запись не найдена")
			return
		}
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, 405, "метод не поддерживается")
		return
	}
	var x ComplianceAsset
	if err := readJSON(r, &x); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	x.Category = cleanComplianceText(x.Category, 80)
	x.Name = cleanComplianceText(x.Name, 180)
	x.Manufacturer = cleanComplianceText(x.Manufacturer, 120)
	x.Version = cleanComplianceText(x.Version, 80)
	x.CertificateNumber = cleanComplianceText(x.CertificateNumber, 120)
	x.CertificateExpiry = cleanComplianceText(x.CertificateExpiry, 20)
	x.Scope = cleanComplianceText(x.Scope, 240)
	x.DocumentURL = cleanComplianceText(x.DocumentURL, 500)
	x.Notes = cleanComplianceText(x.Notes, 1000)
	if x.Category == "" || x.Name == "" {
		writeErr(w, 400, "укажите категорию и наименование")
		return
	}
	if x.DocumentURL != "" && !(strings.HasPrefix(x.DocumentURL, "https://") || strings.HasPrefix(x.DocumentURL, "http://")) {
		writeErr(w, 400, "ссылка на документ должна начинаться с http:// или https://")
		return
	}
	if x.CertificateExpiry != "" {
		if _, err := time.Parse("2006-01-02", x.CertificateExpiry); err != nil {
			writeErr(w, 400, "срок действия сертификата: YYYY-MM-DD")
			return
		}
	}
	// A user-entered certificate is never automatically treated as verified.
	x.Status = "не проверено"
	x.ID, x.UpdatedAt = newID(), time.Now().UTC()
	a.mu.Lock()
	c := a.clientByIDLocked(clientID)
	if c == nil {
		a.mu.Unlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	if len(c.ComplianceAssets) >= maxComplianceAssets {
		a.mu.Unlock()
		writeErr(w, 400, "достигнут лимит записей реестра")
		return
	}
	c.ComplianceAssets = append(c.ComplianceAssets, x)
	a.mu.Unlock()
	a.requestSave()
	writeJSON(w, map[string]interface{}{"ok": true, "asset": x})
}

// startMikroTikSyslog starts an optional UDP receiver. It is disabled unless
// ZENTRIX_SYSLOG_ADDR is explicitly configured, e.g. ":5514". UDP is not
// authenticated: source IP matching a registered device is only a routing
// filter, not cryptographic device identity.
func (a *App) startMikroTikSyslog() {
	a.syslogConns = make(chan struct{}, maxSyslogConns)
	udpAddr := strings.TrimSpace(os.Getenv("ZENTRIX_SYSLOG_ADDR"))
	if udpAddr != "" {
		pc, err := net.ListenPacket("udp", udpAddr)
		if err != nil {
			log.Printf("Syslog UDP listener %s: %v", udpAddr, err)
		} else {
			a.mu.Lock()
			a.syslogAddr = udpAddr
			a.mu.Unlock()
			log.Printf("Syslog UDP listener started on %s", udpAddr)
			go func() {
				defer pc.Close()
				buf := make([]byte, maxSyslogMessage+1)
				for {
					_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, peer, err := pc.ReadFrom(buf)
					if err != nil {
						if ne, ok := err.(net.Error); ok && ne.Timeout() {
							select {
							case <-a.quit:
								return
							default:
								continue
							}
						}
						select {
						case <-a.quit:
							return
						default:
							log.Printf("Syslog UDP receive: %v", err)
							continue
						}
					}
					if n == 0 || n > maxSyslogMessage {
						continue
					}
					udp, ok := peer.(*net.UDPAddr)
					if !ok {
						continue
					}
					a.storeSyslog(udp.IP.String(), string(buf[:n]), "udp")
				}
			}()
		}
	}
	tcpAddr := strings.TrimSpace(os.Getenv("ZENTRIX_SYSLOG_TCP_ADDR"))
	if tcpAddr != "" {
		ln, err := net.Listen("tcp", tcpAddr)
		if err != nil {
			log.Printf("Syslog TCP listener %s: %v", tcpAddr, err)
		} else {
			a.mu.Lock()
			a.syslogTCPAddr = tcpAddr
			a.mu.Unlock()
			log.Printf("Syslog TCP listener started on %s", tcpAddr)
			go func() { <-a.quit; _ = ln.Close() }()
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						select {
						case <-a.quit:
							return
						default:
							log.Printf("Syslog TCP accept: %v", err)
							continue
						}
					}
					go a.serveSyslogConn(conn, "tcp")
				}
			}()
		}
	}

	tlsAddr := strings.TrimSpace(os.Getenv("ZENTRIX_SYSLOG_TLS_ADDR"))
	if tlsAddr != "" {
		certFile, keyFile, caFile := strings.TrimSpace(os.Getenv("ZENTRIX_SYSLOG_TLS_CERT")), strings.TrimSpace(os.Getenv("ZENTRIX_SYSLOG_TLS_KEY")), strings.TrimSpace(os.Getenv("ZENTRIX_SYSLOG_TLS_CLIENT_CA"))
		cert, certErr := tls.LoadX509KeyPair(certFile, keyFile)
		caPEM, caErr := os.ReadFile(caFile)
		clientCAs := x509.NewCertPool()
		if certErr != nil || caErr != nil || !clientCAs.AppendCertsFromPEM(caPEM) {
			log.Printf("Syslog TLS not started: provide valid ZENTRIX_SYSLOG_TLS_CERT, ZENTRIX_SYSLOG_TLS_KEY and ZENTRIX_SYSLOG_TLS_CLIENT_CA")
		} else {
			cfg := &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: clientCAs, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
			ln, err := tls.Listen("tcp", tlsAddr, cfg)
			if err != nil {
				log.Printf("Syslog TLS listener %s: %v", tlsAddr, err)
			} else {
				a.mu.Lock()
				a.syslogTLSAddr = tlsAddr
				a.mu.Unlock()
				log.Printf("Syslog mutual-TLS listener started on %s", tlsAddr)
				go func() { <-a.quit; _ = ln.Close() }()
				go func() {
					for {
						conn, err := ln.Accept()
						if err != nil {
							select {
							case <-a.quit:
								return
							default:
								log.Printf("Syslog TLS accept: %v", err)
								continue
							}
						}
						go a.serveSyslogConn(conn, "tls")
					}
				}()
			}
		}
	}
}

func (a *App) serveSyslogConn(conn net.Conn, protocol string) {
	defer conn.Close()
	if a.syslogConns != nil {
		select {
		case a.syslogConns <- struct{}{}:
			defer func() { <-a.syslogConns }()
		default:
			return // too many connections: TCP is not authenticated
		}
	}
	ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return
	}
	reader := bufio.NewReaderSize(conn, maxSyslogMessage+64)
	for {
		// Idle timeout applies per frame, not to the entire lifetime of a
		// persistent Syslog connection.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		frame, err := readSyslogFrame(reader)
		if len(frame) > 0 {
			a.storeSyslog(ip, string(frame), protocol)
		}
		if err != nil {
			return
		}
	}
}

// readSyslogFrame supports RFC 6587 octet-counting and newline-delimited
// TCP messages. Frame and line sizes are strictly bounded.
func readSyslogFrame(r *bufio.Reader) ([]byte, error) {
	first, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	prefix := []byte{first}
	if first >= '0' && first <= '9' {
		digits := []byte{first}
		for len(digits) <= 6 {
			b, e := r.ReadByte()
			if e != nil {
				return nil, e
			}
			if b == ' ' {
				next, pe := r.Peek(1)
				if pe == nil && next[0] == '<' {
					n, pe := strconv.Atoi(string(digits))
					if pe != nil || n <= 0 || n > maxSyslogMessage {
						return nil, fmt.Errorf("invalid RFC6587 Syslog frame length")
					}
					frame := make([]byte, n)
					if _, pe = io.ReadFull(r, frame); pe != nil {
						return nil, pe
					}
					return bytes.TrimSpace(frame), nil
				}
				prefix = append(digits, ' ')
				break
			}
			if b < '0' || b > '9' {
				prefix = append(digits, b)
				break
			}
			digits = append(digits, b)
		}
		if len(digits) > 6 {
			prefix = digits
		}
	}
	for len(prefix) <= maxSyslogMessage {
		if prefix[len(prefix)-1] == '\n' {
			break
		}
		b, e := r.ReadByte()
		if e != nil {
			return bytes.TrimSpace(prefix), e
		}
		if b == '\n' {
			break
		}
		prefix = append(prefix, b)
	}
	if len(prefix) > maxSyslogMessage {
		return nil, fmt.Errorf("Syslog line exceeds %d bytes", maxSyslogMessage)
	}
	return bytes.TrimSpace(prefix), nil
}

// Compatibility wrapper for existing callers and tests.
func (a *App) storeMikroTikSyslog(sourceIP, message string) { a.storeSyslog(sourceIP, message, "udp") }

func syslogPRI(message string) (int, int) {
	if !strings.HasPrefix(message, "<") {
		return -1, -1
	}
	end := strings.IndexByte(message, '>')
	if end < 2 || end > 5 {
		return -1, -1
	}
	pri, err := strconv.Atoi(message[1:end])
	if err != nil || pri < 0 || pri > 191 {
		return -1, -1
	}
	return pri / 8, pri % 8
}

func syslogKindAllowed(kind string) bool {
	switch kind {
	case "mikrotik", "firewall", "router", "switch", "nas", "camera", "nvr", "ip_pbx", "ip_phone", "server", "pc", "other":
		return true
	}
	return false
}

// storeMikroTikSyslog stores messages from registered equipment. An IP must
// identify exactly one device across all tenants; ambiguous sources are dropped.
func (a *App) storeSyslog(sourceIP, message, protocol string) {
	message = cleanComplianceText(message, maxSyslogMessage)
	if message == "" {
		return
	}
	now := time.Now().UTC()
	// all sources together: a flood (UDP is easy to spoof) must not keep
	// the panel lock busy; checked before a.mu
	a.syslogGlobalMu.Lock()
	if a.syslogGlobal.Start.IsZero() || now.Sub(a.syslogGlobal.Start) >= time.Second {
		a.syslogGlobal = syslogRateWindow{Start: now}
	}
	a.syslogGlobal.Count++
	over := a.syslogGlobal.Count > maxSyslogGlobalPerSecond
	a.syslogGlobalMu.Unlock()
	if over {
		return
	}
	// matching needs only the read lock: foreign sources never take the
	// write lock
	a.mu.RLock()
	var target *Client
	deviceID := ""
	matches := 0
	for _, c := range a.data.Clients {
		if c == nil {
			continue
		}
		for _, d := range c.NetworkDevices {
			if d.Address == sourceIP && syslogKindAllowed(d.Kind) {
				matches++
				target = c
				deviceID = d.ID
			}
		}
		for _, h := range c.Hosts {
			if h == nil || !syslogKindAllowed(h.Kind) {
				continue
			}
			addr := h.Address
			if host, _, err := net.SplitHostPort(addr); err == nil {
				addr = host
			}
			if addr == sourceIP {
				matches++
				target = c
				deviceID = "host:" + h.ID
			}
		}
	}
	a.mu.RUnlock()
	if matches != 1 || target == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	window := a.syslogRate[sourceIP]
	if window.Start.IsZero() || now.Sub(window.Start) >= time.Second {
		window = syslogRateWindow{Start: now}
	}
	if window.Count >= maxSyslogPerSecond {
		return
	}
	window.Count++
	if a.syslogRate == nil {
		a.syslogRate = make(map[string]syslogRateWindow)
	}
	a.syslogRate[sourceIP] = window
	if a.netLogs == nil {
		a.netLogs = map[string][]NetworkLog{}
	}
	logs := a.netLogs[target.ID]
	prev := ""
	if n := len(logs); n > 0 {
		prev = logs[n-1].Hash
	}
	sum := sha256.Sum256([]byte(prev + "|" + now.Format(time.RFC3339Nano) + "|" + deviceID + "|" + sourceIP + "|" + message))
	facility, severity := syslogPRI(message)
	entry := NetworkLog{ReceivedAt: now, DeviceID: deviceID, SourceIP: sourceIP, Message: message, Protocol: protocol, Facility: facility, Severity: severity, Previous: prev, Hash: hex.EncodeToString(sum[:])}
	logs = append(logs, entry)
	if len(logs) > maxNetworkLogs+maxNetworkLogs/10 { // trim in batches, not on every message
		logs = append([]NetworkLog{}, logs[len(logs)-maxNetworkLogs:]...)
	}
	a.netLogs[target.ID] = logs
	// networklogs.json is written by saveNetLogs (at most once a minute and
	// at exit), not the whole data.json on every message
	a.netLogsDirty = true
}

// networkLogsFile keeps the received Syslog apart from data.json: data.json
// holds the configuration and is rewritten (and copied to the standby
// server and backups) on every change; a busy device must not make it grow
// by megabytes and be rewritten several times a second.
const networkLogsFile = "networklogs.json"

// netLogsForLocked returns the stored Syslog of a client (newest last).
func (a *App) netLogsForLocked(clientID string) []NetworkLog {
	logs := a.netLogs[clientID]
	if len(logs) > maxNetworkLogs {
		logs = logs[len(logs)-maxNetworkLogs:]
	}
	return logs
}

// loadNetLogs reads networklogs.json and moves Syslog that 1.0.310–1.0.319
// kept inside data.json (Client.NetworkLogs) into the separate store.
func (a *App) loadNetLogs() {
	a.netLogs = map[string][]NetworkLog{}
	if b, err := os.ReadFile(filepath.Join(a.dir, networkLogsFile)); err == nil {
		var f struct {
			Clients map[string][]NetworkLog `json:"clients"`
		}
		if err := json.Unmarshal(b, &f); err != nil {
			log.Printf("%s: %v", networkLogsFile, err)
		} else if f.Clients != nil {
			a.netLogs = f.Clients
		}
	}
	if a.absorbLegacyNetLogsLocked() {
		a.saveNetLogs()
		a.requestSave() // data.json without the logs
	}
}

// absorbLegacyNetLogsLocked moves Client.NetworkLogs (data.json of
// 1.0.310–1.0.319, an imported backup or a transferred client) into the
// separate store. The caller holds a.mu for writing (or runs at startup).
func (a *App) absorbLegacyNetLogsLocked() bool {
	moved := false
	for _, c := range a.data.Clients {
		if c == nil || len(c.NetworkLogs) == 0 {
			continue
		}
		if a.netLogs == nil {
			a.netLogs = map[string][]NetworkLog{}
		}
		if len(a.netLogs[c.ID]) == 0 {
			a.netLogs[c.ID] = c.NetworkLogs
		}
		c.NetworkLogs = nil
		moved = true
	}
	if moved {
		a.netLogsDirty = true
	}
	return moved
}

// saveNetLogs writes networklogs.json if new messages arrived.
func (a *App) saveNetLogs() {
	a.mu.Lock()
	if !a.netLogsDirty {
		a.mu.Unlock()
		return
	}
	a.netLogsDirty = false
	keep := map[string][]NetworkLog{}
	for _, c := range a.data.Clients {
		if c != nil && len(a.netLogs[c.ID]) > 0 {
			keep[c.ID] = a.netLogsForLocked(c.ID) // a deleted client loses its logs
		}
	}
	b, err := json.Marshal(struct {
		Clients map[string][]NetworkLog `json:"clients"`
	}{keep})
	a.mu.Unlock()
	if err == nil {
		err = writeFileAtomic(filepath.Join(a.dir, networkLogsFile), b)
	}
	if err != nil {
		log.Printf("%s: %v", networkLogsFile, err)
		a.mu.Lock()
		a.netLogsDirty = true
		a.mu.Unlock()
	}
}

func (a *App) apiClientNetworkLogExport(w http.ResponseWriter, r *http.Request, clientID string) {
	a.mu.RLock()
	c := a.clientByIDLocked(clientID)
	if c == nil {
		a.mu.RUnlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	logs := append([]NetworkLog{}, a.netLogsForLocked(c.ID)...)
	a.mu.RUnlock()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="network-syslog-`+strconv.FormatInt(time.Now().Unix(), 10)+`.log"`)
	for _, x := range logs {
		_, _ = io.WriteString(w, x.ReceivedAt.Format(time.RFC3339)+" "+x.Protocol+" "+x.SourceIP+" facility="+strconv.Itoa(x.Facility)+" severity="+strconv.Itoa(x.Severity)+" "+x.Message+" [sha256:"+x.Hash+"]\n")
	}
}

func (x ComplianceAsset) certificateState(now time.Time) string {
	if x.CertificateNumber == "" {
		return "нет номера документа"
	}
	if x.CertificateExpiry == "" {
		return "срок не указан"
	}
	if _, err := time.Parse("2006-01-02", x.CertificateExpiry); err != nil {
		return "дата не подтверждена"
	}
	if x.CertificateExpiry < now.Format("2006-01-02") {
		return "указанный срок истёк; документ не проверен"
	}
	return "срок по записи не истёк; подлинность и область действия не проверены"
}

func networkAuditSummary(devices []NetworkDevice, logs []NetworkLog) string {
	return fmt.Sprintf("Сетевых устройств: %d; принятых Syslog-событий: %d.", len(devices), len(logs))
}
