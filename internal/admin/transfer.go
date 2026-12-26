package admin

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// Transfer of clients and hosts to another computer.
//
// The export file is JSON (format "netmonitor-transfer"); with a password it is
// sealed like a database backup (NMBAK1, AES-256-GCM, key from PBKDF2), so it
// can be opened on any computer — unlike data.json whose passwords are
// protected with DPAPI for the current Windows user. Import merges clients by
// ID or name and hosts by ID or name, so importing the same file twice does
// not create duplicates. Old exports (data.json format) and .nmbak backups are
// accepted as well. Hosts can also be exported / imported as a CSV table
// (Excel).

const transferFormat = "netmonitor-transfer"

type transferPayload struct {
	Format   string    `json:"format"`
	Version  int       `json:"version"`
	App      string    `json:"app"`
	Created  time.Time `json:"created"`
	From     string    `json:"from,omitempty"` // computer name
	Clients  []*Client `json:"clients"`
	Settings *Settings `json:"settings,omitempty"`
	// Server identity: with the agent keys and the TLS certificate the agents
	// keep working after the server has moved (point its address to the new PC).
	AgentKey string `json:"agentKey,omitempty"`
	CertPEM  string `json:"certPem,omitempty"`
	KeyPEM   string `json:"keyPem,omitempty"`
}

type exportReq struct {
	Clients  []string `json:"clients"`  // empty = all
	Secrets  bool     `json:"secrets"`  // passwords of hosts and client secrets
	Server   bool     `json:"server"`   // agent keys and the TLS certificate
	Settings bool     `json:"settings"` // program settings
	Password string   `json:"password"` // empty = plain JSON
}

// buildTransfer collects the export payload.
func (a *App) buildTransfer(req exportReq) (*transferPayload, error) {
	want := map[string]bool{}
	for _, id := range req.Clients {
		want[id] = true
	}
	host, _ := os.Hostname()
	p := &transferPayload{Format: transferFormat, Version: 1, App: version.Version, Created: time.Now(), From: host}
	a.mu.RLock()
	for _, c := range a.sortedClients() {
		if len(want) > 0 && !want[c.ID] {
			continue
		}
		p.Clients = append(p.Clients, exportClient(c, req.Secrets, req.Server))
	}
	if req.Settings {
		s := a.data.Settings
		machineSettings(&s, Settings{})
		s.DataBackupPasswordEnc = ""
		hideSecretEnc(&s)
		if !req.Secrets {
			// the heartbeat address usually contains a secret token
			s.TelegramToken, s.DataBackupPassword, s.HeartbeatURL = "", "", ""
		}
		if !req.Server {
			s.AgentKey = ""
		}
		p.Settings = &s
	}
	if req.Server {
		p.AgentKey = a.data.Settings.AgentKey
	}
	a.mu.RUnlock()
	if len(p.Clients) == 0 && len(want) > 0 {
		return nil, errors.New("не выбрано ни одного клиента")
	}
	if req.Server {
		if _, _, err := loadOrCreateCert(a.dir); err == nil {
			c, _ := os.ReadFile(filepath.Join(a.dir, "agent-cert.pem"))
			k, _ := readAgentKeyPEM(a.dir)
			p.CertPEM, p.KeyPEM = string(c), string(k)
		}
	}
	return p, nil
}

// exportClient returns a deep copy of the client prepared for export.
func exportClient(c *Client, secrets, keys bool) *Client {
	cc := *c
	cc.SecretsEnc = ""
	if !secrets {
		cc.Secrets = ""
	}
	if !keys {
		cc.AgentKey = ""
	}
	cc.Hosts = nil
	for _, h := range c.Hosts {
		hc := *h
		hc.PasswordEnc = ""
		if !secrets {
			hc.Password = ""
		}
		cc.Hosts = append(cc.Hosts, &hc)
	}
	cc.Contacts = append([]Contact(nil), c.Contacts...)
	cc.Maintenance = append([]MaintWindow(nil), c.Maintenance...)
	cc.Backups = append([]BackupRule(nil), c.Backups...)
	cc.AgentKeyEnc = ""
	for i := range cc.Backups {
		cc.Backups[i].PassEnc, cc.Backups[i].APIKeyEnc = "", ""
	}
	return &cc
}

// machineSettings copies the values that belong to this installation (and must
// not travel with an export / import) from cur into s.
//
// Audit A-24: the program started by the Winbox button, the secret and the
// switches of the standby server, the workstations and their keys are not
// taken from a file — otherwise an export file (or a remote workstation
// importing one) would name a program to start on this computer or let a
// stranger in.
func machineSettings(s *Settings, cur Settings) {
	localOnlySettings(s, cur)
	s.OpenInAppWindow, s.AutoStart = cur.OpenInAppWindow, cur.AutoStart
	if cur.GUIPort != 0 {
		s.GUIPort = cur.GUIPort
	}
}

// localOnlySettings: the settings that only the administrator at this
// computer may change (see apiSaveSettings, remoteForbidden "remote/",
// "local/").
func localOnlySettings(s *Settings, cur Settings) {
	s.GUIToken = cur.GUIToken
	// TotpSecret — Google Authenticator этого установления: не вывозится
	// файлом переноса и не ввозится чужой (как GUIToken).
	s.TotpSecret = cur.TotpSecret
	s.Role = cur.Role
	s.RemoteAllow = cur.RemoteAllow
	s.RemoteUsers = cur.RemoteUsers
	s.RemoteServer, s.RemoteFP, s.RemoteToken, s.RemoteTokenEnc = cur.RemoteServer, cur.RemoteFP, cur.RemoteToken, ""
	s.WinboxPath = cur.WinboxPath
	s.FailoverKey, s.StandbyOff, s.FailoverOff, s.FailoverAfterSec = cur.FailoverKey, cur.StandbyOff, cur.FailoverOff, cur.FailoverAfterSec
	// logins of the local console of the main agents (1.0.45): only on
	// /api/console-users — a file neither brings nor carries them
	s.ConsoleUsers = cur.ConsoleUsers
	// секреты под DPAPI (keystore.go): зашифрованные значения — только свои
	keepSecretEnc(s, cur)
}

// cleanImportedFilters applies the checks of the filter editor to the noise
// filters from a file (A-24): known kinds, a pattern where one is required,
// no control characters, at most maxSecFilters.
func cleanImportedFilters(in []report.SecFilter) []report.SecFilter {
	out := []report.SecFilter{}
	seen := map[string]bool{}
	for _, f := range in {
		f.Kind = strings.TrimSpace(f.Kind)
		f.Match, f.Note, f.By = cleanFilterText(f.Match), cleanFilterText(f.Note), cleanFilterText(f.By)
		f.Scope = strings.TrimSpace(f.Scope)
		if f.Scope == "" {
			f.Scope = "all"
		}
		if f.Scope != "all" && !strings.HasPrefix(f.Scope, "client:") && !strings.HasPrefix(f.Scope, "agent:") {
			continue
		}
		k := f.Kind + "\x00" + strings.ToLower(f.Match) + "\x00" + f.Scope
		if !report.SecFilterKindOK(f.Kind, f.Match) || seen[k] || len(out) >= maxSecFilters {
			continue
		}
		seen[k] = true
		if f.ID == "" {
			f.ID = newID()
		}
		out = append(out, f)
	}
	return out
}

// sealTransfer encodes the payload: plain JSON or an encrypted container.
func sealTransfer(p *transferPayload, password string) ([]byte, error) {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	if password == "" {
		return b, nil
	}
	return sealBackup(b, password)
}

// openTransfer decodes an export file, an old JSON export or a backup.
func openTransfer(b []byte, password string) (*transferPayload, bool, error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	encrypted := false
	if bytes.HasPrefix(b, []byte(bakMagic)) && len(b) > len(bakMagic) {
		encrypted = b[len(bakMagic)] == 'P'
		plain, err := unsealBytes(b, password)
		if err != nil {
			return nil, encrypted, err
		}
		b = plain
	}
	if err := checkImportShape(b); err != nil {
		return nil, encrypted, err
	}
	var probe struct {
		Format string          `json:"format"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return nil, encrypted, errors.New("файл не похож на выгрузку Zentrix CSL: " + err.Error())
	}
	switch {
	case probe.Format == transferFormat:
		var p transferPayload
		if err := json.Unmarshal(b, &p); err != nil {
			return nil, encrypted, errors.New("файл повреждён: " + err.Error())
		}
		return &p, encrypted, nil
	case len(probe.Data) > 0 && probe.Data[0] == '{': // database backup
		var bp backupPayload
		if err := json.Unmarshal(b, &bp); err != nil || bp.Data == nil {
			return nil, encrypted, errors.New("файл повреждён")
		}
		s := bp.Data.Settings
		return &transferPayload{Format: transferFormat, App: bp.App, Created: bp.Created, Clients: bp.Data.Clients, Settings: &s, AgentKey: s.AgentKey}, encrypted, nil
	default: // export of older versions (data.json format)
		var d dataFile
		if err := json.Unmarshal(b, &d); err != nil || (len(d.Clients) == 0 && d.Settings.GUIPort == 0) {
			return nil, encrypted, errors.New("в файле нет клиентов Zentrix CSL")
		}
		s := d.Settings
		return &transferPayload{Format: transferFormat, Clients: d.Clients, Settings: &s, AgentKey: s.AgentKey}, encrypted, nil
	}
}

// unsealBytes opens an NMBAK1 container and returns the JSON inside.
func unsealBytes(b []byte, password string) ([]byte, error) {
	mode := b[len(bakMagic)]
	body := b[len(bakMagic)+1:]
	var z []byte
	switch mode {
	case 'D':
		s := unprotect(string(body))
		if s == "" {
			return nil, errors.New("файл зашифрован для другого пользователя Windows — сделайте выгрузку с паролем")
		}
		z = []byte(s)
	case 'P':
		if password == "" {
			return nil, errBackupPassword
		}
		if len(body) < 16+12+16 {
			return nil, errors.New("файл повреждён")
		}
		salt, nonce, ct := body[:16], body[16:28], body[28:]
		key := pbkdf2SHA256([]byte(password), salt, bakRounds, 32)
		blk, _ := aes.NewCipher(key)
		gcm, _ := cipher.NewGCM(blk)
		plain, err := gcm.Open(nil, nonce, ct, []byte(bakMagic+"P"))
		if err != nil {
			return nil, errBackupPassword
		}
		z = plain
	default:
		return nil, errors.New("неизвестный формат файла")
	}
	plain, err := gunzipBytes(z)
	if err != nil {
		return nil, errors.New("файл повреждён: " + err.Error())
	}
	return plain, nil
}

// ---------------------------------------------------------------- merge

type importReq struct {
	Data     []byte   `json:"data"` // file content (base64 in JSON)
	Password string   `json:"password"`
	Mode     string   `json:"mode"`    // merge (default) | replace
	Clients  []string `json:"clients"` // IDs from the file; empty = all
	Settings bool     `json:"settings"`
	Server   bool     `json:"server"` // agent key and TLS certificate
	Preview  bool     `json:"preview"`
}

type importResult struct {
	Added        int `json:"added"`
	Updated      int `json:"updated"`
	Removed      int `json:"removed"`
	HostsAdded   int `json:"hostsAdded"`
	HostsUpdated int `json:"hostsUpdated"`
}

// matchClientLocked finds the local client for an imported one: by ID, then by name.
func (a *App) matchClientLocked(c *Client) *Client {
	if c.ID != "" {
		if x := a.findClient(c.ID); x != nil {
			return x
		}
	}
	name := normName(c.Name)
	for _, x := range a.data.Clients {
		if normName(x.Name) == name {
			return x
		}
	}
	return nil
}

func normName(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), " ")) }

// keyUsedLocked reports whether an agent key belongs to a client other than except.
func (a *App) keyUsedLocked(key string, except *Client) bool {
	for _, c := range a.data.Clients {
		if c != except && c.AgentKey == key {
			return true
		}
	}
	return false
}

// mergeClientLocked updates dst with the configuration from src. Hosts are
// matched by ID, then by name; hosts missing in src are kept. Local IDs are
// preserved, so history and status stay attached.
func mergeClientLocked(dst, src *Client, res *importResult) {
	idMap := map[string]string{} // src host ID -> local host ID
	byID := map[string]*Host{}
	byName := map[string]*Host{}
	for _, h := range dst.Hosts {
		byID[h.ID] = h
		byName[normName(h.Name)] = h
	}
	var added []*Host
	for _, sh := range src.Hosts {
		if sh == nil || strings.TrimSpace(sh.Name) == "" {
			continue
		}
		h := byID[sh.ID]
		if h == nil {
			h = byName[normName(sh.Name)]
		}
		nh := *sh
		if nh.Password == "" && nh.PasswordEnc != "" {
			nh.Password = unprotect(nh.PasswordEnc)
		}
		nh.PasswordEnc = ""
		migrateHost(&nh)
		if h != nil {
			if nh.Password == "" {
				nh.Password = h.Password // the export was made without passwords
			}
			idMap[sh.ID] = h.ID
			nh.ID = h.ID
			*h = nh
			res.HostsUpdated++
			continue
		}
		if nh.ID == "" || byID[nh.ID] != nil {
			nh.ID = newID()
		}
		idMap[sh.ID] = nh.ID
		hp := &nh
		byID[hp.ID] = hp
		added = append(added, hp)
		res.HostsAdded++
	}
	dst.Hosts = append(dst.Hosts, added...)
	for _, h := range dst.Hosts {
		if id, ok := idMap[h.ParentID]; ok {
			h.ParentID = id
		}
		cleanHost(h)
	}
	// client fields (keep local ID, agent key, maintenance state)
	keepID, keepKey, keepHosts, keepKeyEnc := dst.ID, dst.AgentKey, dst.Hosts, dst.AgentKeyEnc
	keepPaused, keepUntil, keepCreated := dst.Paused, dst.PausedUntil, dst.CreatedAt
	secrets := dst.Secrets
	*dst = *src
	dst.ID, dst.AgentKey, dst.Hosts, dst.AgentKeyEnc = keepID, keepKey, keepHosts, keepKeyEnc
	scrubBackupEnc(dst)
	dst.Paused, dst.PausedUntil, dst.CreatedAt = keepPaused, keepUntil, keepCreated
	if dst.Secrets == "" && src.SecretsEnc != "" {
		dst.Secrets = unprotect(src.SecretsEnc)
	}
	if dst.Secrets == "" {
		dst.Secrets = secrets
	}
	dst.SecretsEnc = ""
	dst.UpdatedAt = time.Now()
	validateParents(dst)
}

// newClientLocked adds an imported client that does not exist here.
func (a *App) newClientLocked(src *Client, res *importResult) {
	c := *src
	if c.ID == "" || a.findClient(c.ID) != nil {
		c.ID = newID()
	}
	c.AgentKeyEnc = ""
	if c.AgentKey == "" || a.keyUsedLocked(c.AgentKey, nil) {
		c.AgentKey = newKey()
	}
	c.Backups = append([]BackupRule(nil), c.Backups...)
	scrubBackupEnc(&c)
	if c.Secrets == "" && c.SecretsEnc != "" {
		c.Secrets = unprotect(c.SecretsEnc)
	}
	c.SecretsEnc = ""
	c.Hosts = nil
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now()
	}
	cp := &c
	used := map[string]bool{}
	for _, x := range a.data.Clients {
		for _, h := range x.Hosts {
			used[h.ID] = true
		}
	}
	idMap := map[string]string{}
	for _, sh := range src.Hosts {
		if sh == nil || strings.TrimSpace(sh.Name) == "" {
			continue
		}
		h := *sh
		if h.Password == "" && h.PasswordEnc != "" {
			h.Password = unprotect(h.PasswordEnc)
		}
		h.PasswordEnc = ""
		if h.ID == "" || used[h.ID] {
			h.ID = newID()
		}
		used[h.ID] = true
		idMap[sh.ID] = h.ID
		migrateHost(&h)
		cp.Hosts = append(cp.Hosts, &h)
		res.HostsAdded++
	}
	for _, h := range cp.Hosts {
		if id, ok := idMap[h.ParentID]; ok {
			h.ParentID = id
		}
		cleanHost(h)
	}
	validateParents(cp)
	a.data.Clients = append(a.data.Clients, cp)
	res.Added++
}

// importPreview describes what an import would do.
func (a *App) importPreview(p *transferPayload, encrypted bool) map[string]interface{} {
	a.mu.RLock()
	defer a.mu.RUnlock()
	type cl struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Hosts  int    `json:"hosts"`
		Match  string `json:"match"` // "" (new) | name of the local client
		Update int    `json:"update"`
		New    int    `json:"new"`
	}
	var list []cl
	hosts := 0
	for _, c := range p.Clients {
		if c == nil || strings.TrimSpace(c.Name) == "" {
			continue
		}
		x := cl{ID: c.ID, Name: c.Name, Hosts: len(c.Hosts)}
		hosts += len(c.Hosts)
		if m := a.matchClientLocked(c); m != nil {
			x.Match = m.Name
			names := map[string]bool{}
			ids := map[string]bool{}
			for _, h := range m.Hosts {
				names[normName(h.Name)] = true
				ids[h.ID] = true
			}
			for _, h := range c.Hosts {
				if ids[h.ID] || names[normName(h.Name)] {
					x.Update++
				} else {
					x.New++
				}
			}
		} else {
			x.New = len(c.Hosts)
		}
		list = append(list, x)
	}
	return map[string]interface{}{
		"from": p.From, "created": p.Created, "app": p.App, "encrypted": encrypted,
		"clients": list, "hosts": hosts, "local": len(a.data.Clients),
		"hasSettings": p.Settings != nil, "hasServer": p.CertPEM != "" && p.KeyPEM != "",
		"hasPasswords":    hasPasswords(p),
		"settingsChanges": settingsChanges(p.Settings, a.data.Settings),
	}
}

// settingsChanges lists the imported settings that decide where the alerts
// and the data go and who may command the bot — shown before the import so
// that a file from a stranger does not silently redirect them (A-24).
func settingsChanges(in *Settings, cur Settings) []string {
	out := []string{}
	if in == nil {
		return out
	}
	if in.TelegramChat != "" && in.TelegramChat != cur.TelegramChat {
		out = append(out, "чат Telegram для уведомлений: "+trimRunes(in.TelegramChat, 40))
	}
	if in.TelegramToken != "" && in.TelegramToken != cur.TelegramToken {
		out = append(out, "бот Telegram (другой токен)")
	}
	if in.HeartbeatURL != "" && in.HeartbeatURL != cur.HeartbeatURL {
		out = append(out, "адрес сигнала «я жив»: "+trimRunes(heartbeatHost(in.HeartbeatURL), 60))
	}
	if d := strings.TrimSpace(in.DataBackupDir); d != "" && !strings.EqualFold(d, strings.TrimSpace(cur.DataBackupDir)) {
		out = append(out, "папка резервных копий: "+trimRunes(d, 80))
	}
	if n := len(in.OnCall.Staff); n > 0 && n != len(cur.OnCall.Staff) {
		out = append(out, fmt.Sprintf("дежурные (могут управлять ботом): %d", n))
	}
	if n := len(cleanImportedFilters(in.SecFilters)); n != len(cur.SecFilters) {
		out = append(out, fmt.Sprintf("фильтры шума безопасности: %d (сейчас %d)", n, len(cur.SecFilters)))
	}
	if in.SecOff != cur.SecOff && in.SecOff {
		out = append(out, "контроль безопасности серверов будет выключен")
	}
	return out
}

func heartbeatHost(u string) string {
	if pu, err := url.Parse(strings.TrimSpace(u)); err == nil && pu.Host != "" {
		return pu.Scheme + "://" + pu.Host + "/…"
	}
	return "…"
}

func hasPasswords(p *transferPayload) bool {
	for _, c := range p.Clients {
		if c != nil {
			for _, h := range c.Hosts {
				if h.Password != "" || h.PasswordEnc != "" {
					return true
				}
			}
		}
	}
	return false
}

// applyImport merges (or replaces) the clients and optionally the settings and
// the server identity.
func (a *App) applyImport(p *transferPayload, req importReq) (importResult, error) {
	var res importResult
	want := map[string]bool{}
	for _, id := range req.Clients {
		want[id] = true
	}
	var certPEM, keyPEM string
	if req.Server && p.CertPEM != "" && p.KeyPEM != "" {
		certPEM, keyPEM = p.CertPEM, p.KeyPEM
	}
	a.mu.Lock()
	saveData(a.dir, a.data)
	if b, err := os.ReadFile(filepath.Join(a.dir, "data.json")); err == nil {
		os.WriteFile(filepath.Join(a.dir, "data.before-import-"+time.Now().Format("20060102-150405")+".json"), b, 0600)
	}
	if req.Mode == "replace" {
		res.Removed = len(a.data.Clients)
		a.data.Clients = nil
		for _, al := range a.alerts {
			if al.Active {
				a.resolveLocked(al.Key, "", true)
			}
		}
		a.status = map[string]*HostStatus{}
	}
	for _, c := range p.Clients {
		if c == nil || strings.TrimSpace(c.Name) == "" || (len(want) > 0 && !want[c.ID]) {
			continue
		}
		if m := a.matchClientLocked(c); m != nil {
			mergeClientLocked(m, c, &res)
			if req.Server && c.AgentKey != "" && !a.keyUsedLocked(c.AgentKey, m) {
				m.AgentKey = c.AgentKey // server move: agents keep their key
			}
			res.Updated++
		} else {
			if !req.Server {
				c.AgentKey = ""
			}
			a.newClientLocked(c, &res)
		}
	}
	if req.Settings && p.Settings != nil {
		s := *p.Settings
		cur := a.data.Settings
		machineSettings(&s, cur)
		if s.AgentKey == "" || !req.Server {
			s.AgentKey = cur.AgentKey
		}
		if s.TelegramToken == "" {
			s.TelegramToken = cur.TelegramToken
		}
		if s.HeartbeatURL == "" {
			s.HeartbeatURL = cur.HeartbeatURL
		}
		s.SecFilters = cleanImportedFilters(s.SecFilters)
		if s.DataBackupPassword == "" && s.DataBackupPasswordEnc != "" {
			s.DataBackupPassword = unprotect(s.DataBackupPasswordEnc)
		}
		s.DataBackupPasswordEnc = ""
		fixSettings(&s)
		a.data.Settings = s
	} else if req.Server && p.AgentKey != "" {
		a.data.Settings.AgentKey = p.AgentKey
	}
	a.logLocked("info", "", "Загрузка клиентов из файла", fmt.Sprintf("Добавлено клиентов: %d, обновлено: %d, узлов добавлено: %d, обновлено: %d%s",
		res.Added, res.Updated, res.HostsAdded, res.HostsUpdated, map[bool]string{true: ", прежние клиенты заменены", false: ""}[req.Mode == "replace"]))
	running := a.agentSrv != nil
	a.mu.Unlock()
	if certPEM != "" {
		if err := installCert(a.dir, certPEM, keyPEM); err != nil {
			return res, err
		}
	}
	a.requestSave()
	if running && (certPEM != "" || req.Settings) {
		a.restartAgentServer()
	}
	a.wake()
	return res, nil
}

// installCert replaces the TLS certificate of the agent endpoint.
func installCert(dir, certPEM, keyPEM string) error {
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return errors.New("сертификат в файле повреждён: " + err.Error())
	}
	cp := filepath.Join(dir, "agent-cert.pem")
	for _, p := range []string{cp, filepath.Join(dir, agentKeyFileEnc)} {
		if b, err := os.ReadFile(p); err == nil {
			os.WriteFile(p+".before-import", b, 0600)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, agentKeyFile)); err == nil {
		os.WriteFile(filepath.Join(dir, agentKeyFile+".before-import"), b, 0600)
	}
	if err := os.WriteFile(cp, []byte(certPEM), 0600); err != nil {
		return err
	}
	return writeAgentKeyPEM(dir, []byte(keyPEM))
}

// ---------------------------------------------------------------- CSV (Excel)

var csvHeader = []string{"Клиент", "Узел", "Тип", "Адрес", "Подключение", "VPN", "VPN IP", "Агент", "Зависит от",
	"Ping", "TCP порты", "HTTP URL", "Интервал, с", "Важный", "Включён", "Модель", "Логин", "Пароль", "Веб-интерфейс", "Примечание"}

var kindCodes = []string{"server", "router", "switch", "nas", "camera", "pc", "other", "esxi", "bmc"}

func yesNo(b bool) string {
	if b {
		return "да"
	}
	return "нет"
}

// hostsCSV returns all hosts as a table for Excel (UTF-8 with BOM, ';').
func (a *App) hostsCSV(passwords bool) []byte {
	var buf bytes.Buffer
	buf.WriteString("\xef\xbb\xbf")
	w := csv.NewWriter(&buf)
	w.Comma = ';'
	w.UseCRLF = true
	w.Write(csvHeader)
	a.mu.RLock()
	for _, c := range a.sortedClients() {
		names := map[string]string{}
		for _, h := range c.Hosts {
			names[h.ID] = h.Name
		}
		for _, h := range c.Hosts {
			pw := ""
			if passwords {
				pw = h.Password
			}
			interval := ""
			if h.Interval > 0 {
				interval = strconv.Itoa(h.Interval)
			}
			w.Write([]string{c.Name, h.Name, h.Kind, h.Address, h.Conn, h.VPN, h.VPNIP, h.Agent, names[h.ParentID],
				yesNo(h.Ping), h.TCPPorts, h.HTTPURL, interval, yesNo(h.Critical), yesNo(h.Enabled), h.Model, h.Login, pw, h.WebURL, h.Notes})
		}
	}
	a.mu.RUnlock()
	w.Flush()
	return buf.Bytes()
}

// cp1251 decodes text saved by Excel in the Windows-1251 code page.
func cp1251(b []byte) string {
	const hi = "ЂЃ‚ѓ„…†‡€‰Љ‹ЊЌЋЏђ‘’“”•–—\u0098™љ›њќћџ\u00a0ЎўЈ¤Ґ¦§Ё©Є«¬\u00ad®Ї°±Ііґµ¶·ё№є»јЅѕї"
	tbl := []rune(hi)
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c < 0x80:
			sb.WriteByte(c)
		case c >= 0xC0:
			sb.WriteRune(rune(0x410 + int(c) - 0xC0))
		default:
			sb.WriteRune(tbl[c-0x80])
		}
	}
	return sb.String()
}

type csvRow struct {
	line   int
	client string
	h      Host
	parent string
	pw     bool            // the password column is filled
	empty  map[string]bool // columns left empty in this row (keep existing values)
}

// parseHostsCSV reads a table exported by hostsCSV (columns may be reordered;
// Russian Excel uses ';', others ',' or tab; UTF-8 or Windows-1251).
func parseHostsCSV(b []byte) ([]csvRow, error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	text := string(b)
	if !utf8.Valid(b) {
		text = cp1251(b)
	}
	first := text
	if i := strings.IndexAny(text, "\r\n"); i >= 0 {
		first = text[:i]
	}
	comma := ';'
	switch {
	case strings.Count(first, ";") > 0:
	case strings.Count(first, "\t") > 0:
		comma = '\t'
	case strings.Count(first, ",") > 0:
		comma = ','
	}
	r := csv.NewReader(strings.NewReader(text))
	r.Comma = comma
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	recs, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("не удалось прочитать таблицу: %v", err)
	}
	if len(recs) < 2 {
		return nil, errors.New("в таблице нет строк с узлами")
	}
	col := map[string]int{}
	for i, h := range recs[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(rec []string, name string) string {
		if i, ok := col[strings.ToLower(name)]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	if _, ok := col["клиент"]; !ok {
		return nil, errors.New("нет столбца «Клиент» — используйте таблицу, выгруженную из Zentrix CSL")
	}
	if _, ok := col["узел"]; !ok {
		return nil, errors.New("нет столбца «Узел»")
	}
	_, hasPw := col["пароль"]
	boolOf := func(s string, d bool) bool {
		switch strings.ToLower(s) {
		case "да", "yes", "1", "true", "+", "вкл":
			return true
		case "нет", "no", "0", "false", "-", "выкл":
			return false
		}
		return d
	}
	var out []csvRow
	for i, rec := range recs[1:] {
		cl, name := get(rec, "Клиент"), get(rec, "Узел")
		if cl == "" && name == "" {
			continue
		}
		if cl == "" || name == "" {
			return nil, fmt.Errorf("строка %d: нужно заполнить «Клиент» и «Узел»", i+2)
		}
		h := Host{Name: name, Kind: kindCode(get(rec, "Тип")), Address: get(rec, "Адрес"), Conn: connCode(get(rec, "Подключение")),
			VPN: strings.ToLower(get(rec, "VPN")), VPNIP: get(rec, "VPN IP"), Agent: get(rec, "Агент"),
			Ping: boolOf(get(rec, "Ping"), true), TCPPorts: get(rec, "TCP порты"), HTTPURL: get(rec, "HTTP URL"),
			Critical: boolOf(get(rec, "Важный"), false), Enabled: boolOf(get(rec, "Включён"), true),
			Model: get(rec, "Модель"), Login: get(rec, "Логин"), Password: get(rec, "Пароль"), WebURL: get(rec, "Веб-интерфейс"), Notes: get(rec, "Примечание")}
		if v := get(rec, "Интервал, с"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("строка %d: интервал «%s» — нужно число секунд", i+2, v)
			}
			h.Interval = n
		}
		if h.Address == "" && h.VPNIP == "" {
			return nil, fmt.Errorf("строка %d (%s): не указан адрес", i+2, name)
		}
		if h.Conn == "vpn" && h.VPNIP == "" {
			h.VPNIP, h.Address = h.Address, ""
		}
		if (h.Conn == "vpn" || h.Conn == "auto") && h.VPN == "" {
			h.VPN = "radmin"
		}
		empty := map[string]bool{}
		for _, name := range csvHeader {
			if get(rec, name) == "" {
				empty[name] = true
			}
		}
		out = append(out, csvRow{line: i + 2, client: cl, h: h, parent: get(rec, "Зависит от"), pw: hasPw && h.Password != "", empty: empty})
	}
	return out, nil
}

func kindCode(s string) string {
	l := strings.ToLower(strings.TrimSpace(s))
	for _, k := range kindCodes {
		if l == k || l == strings.ToLower(kindName(k)) {
			return k
		}
	}
	switch {
	case l == "":
		return "server"
	case strings.Contains(l, "роутер") || strings.Contains(l, "маршрутизатор") || strings.Contains(l, "шлюз"):
		return "router"
	case strings.Contains(l, "коммутатор"):
		return "switch"
	case strings.Contains(l, "esxi") || strings.Contains(l, "vmware"):
		return "esxi"
	case strings.Contains(l, "idrac") || strings.Contains(l, "ilo") || strings.Contains(l, "bmc"):
		return "bmc"
	case strings.Contains(l, "сервер"):
		return "server"
	case strings.Contains(l, "камер") || strings.Contains(l, "регистратор"):
		return "camera"
	case strings.Contains(l, "хранилищ"):
		return "nas"
	case strings.Contains(l, "компьютер") || strings.Contains(l, "пк"):
		return "pc"
	}
	return "other"
}

func connCode(s string) string {
	l := strings.ToLower(strings.TrimSpace(s))
	switch {
	case l == "vpn" || strings.HasPrefix(l, "через vpn"):
		return "vpn"
	case l == "auto" || strings.HasPrefix(l, "авто"):
		return "auto"
	case l == "agent" || strings.HasPrefix(l, "агент") || l == "lan":
		return "agent"
	}
	return "direct"
}

// importCSV merges the table into the database: clients by name, hosts by
// client + name. Missing clients are created.
func (a *App) importCSV(rows []csvRow, preview bool) map[string]interface{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	type change struct {
		Client string `json:"client"`
		Host   string `json:"host"`
		Action string `json:"action"` // new-client, add, update
	}
	var changes []change
	newClients := map[string]*Client{}
	clientOf := func(name string) (*Client, bool) {
		n := normName(name)
		for _, c := range a.data.Clients {
			if normName(c.Name) == n {
				return c, false
			}
		}
		if c := newClients[n]; c != nil {
			return c, true
		}
		c := &Client{ID: newID(), Name: name, Priority: "normal", AgentKey: newKey(), CreatedAt: time.Now(), UpdatedAt: time.Now()}
		newClients[n] = c
		return c, true
	}
	if !preview {
		saveData(a.dir, a.data)
		if b, err := os.ReadFile(filepath.Join(a.dir, "data.json")); err == nil {
			os.WriteFile(filepath.Join(a.dir, "data.before-import-"+time.Now().Format("20060102-150405")+".json"), b, 0600)
		}
	}
	added, updated := 0, 0
	touched := map[*Client]bool{}
	type pend struct {
		c      *Client
		h      *Host
		parent string
	}
	var parents []pend
	seen := map[string]bool{} // client+host already met in this table (preview)
	for _, r := range rows {
		c, isNew := clientOf(r.client)
		var ex *Host
		for _, h := range c.Hosts {
			if normName(h.Name) == normName(r.h.Name) {
				ex = h
				break
			}
		}
		key := normName(c.Name) + "\x00" + normName(r.h.Name)
		act := "add"
		if ex != nil || preview && seen[key] {
			act = "update"
		} else if isNew {
			act = "new-client"
		}
		seen[key] = true
		changes = append(changes, change{Client: c.Name, Host: r.h.Name, Action: act})
		if preview {
			if act == "update" {
				updated++
			} else {
				added++
			}
			continue
		}
		h := r.h
		if ex != nil {
			// fields that are not in the table are kept
			keep := *ex
			h.ID = ex.ID
			h.Timeout, h.FailThreshold, h.RDPPort = keep.Timeout, keep.FailThreshold, keep.RDPPort
			h.VPNAdapter, h.VPNNetwork, h.ParentID = keep.VPNAdapter, keep.VPNNetwork, keep.ParentID
			h.RadminIP, h.RadminNetwork = keep.RadminIP, keep.RadminNetwork
			h.SNMP, h.SNMPCommunity, h.SNMPPort, h.SNMPIfs = keep.SNMP, keep.SNMPCommunity, keep.SNMPPort, keep.SNMPIfs
			h.Cfg, h.CfgType, h.CfgPort, h.CfgCmd, h.TempMax = keep.Cfg, keep.CfgType, keep.CfgPort, keep.CfgCmd, keep.TempMax
			if !r.pw {
				h.Password = keep.Password
			}
			// empty cells do not erase what is already filled in
			e := r.empty
			if e["Тип"] {
				h.Kind = keep.Kind
			}
			if e["Подключение"] {
				h.Conn, h.Address, h.VPNIP = keep.Conn, keep.Address, keep.VPNIP
				if !e["Адрес"] {
					h.Address = r.h.Address
				}
			}
			if e["VPN"] {
				h.VPN = keep.VPN
			}
			if e["VPN IP"] && h.VPNIP == "" {
				h.VPNIP = keep.VPNIP
			}
			if e["Агент"] {
				h.Agent = keep.Agent
			}
			if e["Ping"] {
				h.Ping = keep.Ping
			}
			if e["TCP порты"] {
				h.TCPPorts = keep.TCPPorts
			}
			if e["HTTP URL"] {
				h.HTTPURL = keep.HTTPURL
			}
			if e["Интервал, с"] {
				h.Interval = keep.Interval
			}
			if e["Важный"] {
				h.Critical = keep.Critical
			}
			if e["Включён"] {
				h.Enabled = keep.Enabled
			}
			if e["Модель"] {
				h.Model = keep.Model
			}
			if e["Логин"] {
				h.Login = keep.Login
			}
			if e["Веб-интерфейс"] {
				h.WebURL = keep.WebURL
			}
			if e["Примечание"] {
				h.Notes = keep.Notes
			}
			cleanHost(&h)
			*ex = h
			updated++
			parents = append(parents, pend{c, ex, r.parent})
		} else {
			h.ID = newID()
			cleanHost(&h)
			hp := &h
			c.Hosts = append(c.Hosts, hp)
			added++
			parents = append(parents, pend{c, hp, r.parent})
		}
		touched[c] = true
	}
	if !preview {
		for _, c := range newClients {
			a.data.Clients = append(a.data.Clients, c)
		}
		for _, p := range parents {
			if p.parent == "" {
				continue
			}
			for _, x := range p.c.Hosts {
				if x != p.h && normName(x.Name) == normName(p.parent) {
					p.h.ParentID = x.ID
					break
				}
			}
		}
		for c := range touched {
			c.UpdatedAt = time.Now()
			validateParents(c)
		}
		a.logLocked("info", "", "Загрузка узлов из таблицы", fmt.Sprintf("Узлов добавлено: %d, обновлено: %d, новых клиентов: %d", added, updated, len(newClients)))
		a.requestSave()
		go a.wake()
	}
	return map[string]interface{}{"changes": changes, "added": added, "updated": updated, "newClients": len(newClients)}
}

// ---------------------------------------------------------------- HTTP

func (a *App) apiTransfer(w http.ResponseWriter, r *http.Request, sub string) {
	switch {
	case sub == "export" && r.Method == "POST":
		var req exportReq
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		p, err := a.buildTransfer(req)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		b, err := sealTransfer(p, req.Password)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		name := "netmonitor-export-" + time.Now().Format("2006-01-02")
		if req.Password != "" {
			name += ".nmexport"
		} else {
			name += ".json"
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Write(b)
		a.mu.Lock()
		a.logLocked("info", "", "Выгрузка клиентов в файл", fmt.Sprintf("Клиентов: %d, пароли: %s, ключи и сертификат: %s, шифрование: %s",
			len(p.Clients), yesNo(req.Secrets), yesNo(req.Server), yesNo(req.Password != "")))
		a.mu.Unlock()
	case sub == "import" && r.Method == "POST":
		var req importReq
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		p, enc, err := openTransfer(req.Data, req.Password)
		if err != nil {
			code := 400
			if err == errBackupPassword {
				code = 401
			}
			writeErr(w, code, err.Error())
			return
		}
		if req.Preview {
			writeJSON(w, a.importPreview(p, enc))
			return
		}
		res, err := a.applyImport(p, req)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, res)
	case sub == "csv" && r.Method == "GET":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="netmonitor-hosts-`+time.Now().Format("2006-01-02")+`.csv"`)
		w.Write(a.hostsCSV(r.URL.Query().Get("passwords") == "1"))
	case sub == "csv" && r.Method == "POST":
		var req struct {
			Data    []byte `json:"data"`
			Preview bool   `json:"preview"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		rows, err := parseHostsCSV(req.Data)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, a.importCSV(rows, req.Preview))
	default:
		writeErr(w, 404, "not found")
	}
}
