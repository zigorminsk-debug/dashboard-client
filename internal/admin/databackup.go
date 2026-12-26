package admin

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/jsonlimit"
	"github.com/zigorminsk-debug/dashboard-client/internal/pwhash"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// Backups of the Zentrix CSL database (clients, settings, incidents).
//
// File format (.nmbak):
//
//	"NMBAK1\n" | mode byte | payload
//	mode 'P': salt(16) | nonce(12) | AES-256-GCM(gzip(json)) with a key
//	          derived from the password (PBKDF2-HMAC-SHA256, 200k rounds) —
//	          can be restored on any computer;
//	mode 'D': DPAPI-protected gzip(json) — only this Windows user can
//	          restore it (used when no password is set).

const (
	bakMagic  = "NMBAK1\n"
	bakRounds = 200000
	bakExt    = ".nmbak"
)

type backupPayload struct {
	Version   int         `json:"version"`
	App       string      `json:"app"`
	Created   time.Time   `json:"created"`
	Data      *dataFile   `json:"data"`
	Incidents []*Incident `json:"incidents,omitempty"`
}

// pbkdf2SHA256 implements PBKDF2 (RFC 8018) with HMAC-SHA256 (internal/pwhash).
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	return pwhash.Key(password, salt, iter, keyLen)
}

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

func gunzipBytes(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, 200<<20))
}

// sealBackup encrypts the payload.
func sealBackup(plain []byte, password string) ([]byte, error) {
	z := gzipBytes(plain)
	out := []byte(bakMagic)
	if password == "" {
		enc := protect(string(z))
		if enc == "" {
			return nil, errors.New("не удалось зашифровать резервную копию")
		}
		out = append(out, 'D')
		return append(out, enc...), nil
	}
	salt := make([]byte, 16)
	nonce := make([]byte, 12)
	rand.Read(salt)
	rand.Read(nonce)
	key := pbkdf2SHA256([]byte(password), salt, bakRounds, 32)
	blk, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(blk)
	out = append(out, 'P')
	out = append(out, salt...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, z, []byte(bakMagic+"P")), nil
}

var errBackupPassword = errors.New("неверный пароль резервной копии")

// openBackup decrypts a backup file.
func openBackup(b []byte, password string) (*backupPayload, error) {
	if !bytes.HasPrefix(b, []byte(bakMagic)) || len(b) < len(bakMagic)+1 {
		// plain JSON export (netmonitor-backup-*.json) is accepted as well
		var d dataFile
		if checkImportShape(b) == nil && json.Unmarshal(b, &d) == nil && (len(d.Clients) > 0 || d.Settings.GUIPort != 0) {
			return &backupPayload{Data: &d}, nil
		}
		return nil, errors.New("это не резервная копия Zentrix CSL")
	}
	mode := b[len(bakMagic)]
	body := b[len(bakMagic)+1:]
	var z []byte
	switch mode {
	case 'D':
		s := unprotect(string(body))
		if s == "" {
			return nil, errors.New("копия зашифрована для другого пользователя Windows — задайте пароль копий в настройках и создайте новую копию")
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
		return nil, errors.New("неизвестный формат копии")
	}
	plain, err := gunzipBytes(z)
	if err != nil {
		return nil, errors.New("файл повреждён: " + err.Error())
	}
	if err := checkImportShape(plain); err != nil {
		return nil, err
	}
	var p backupPayload
	if err := json.Unmarshal(plain, &p); err != nil || p.Data == nil {
		return nil, errors.New("файл повреждён")
	}
	return &p, nil
}

// importLimits: a copy or an export file comes from someone else's hands
// (pentest A-25): millions of «{}» in 200 MB would take gigabytes of memory
// while decoding. A real file of a hundred clients with incidents holds tens
// of thousands of objects.
var importLimits = jsonlimit.Limits{Array: 200000, Containers: 500000, Depth: 64}

func checkImportShape(b []byte) error {
	if jsonlimit.Check(b, importLimits) != nil {
		return errors.New("файл слишком сложный для выгрузки Zentrix CSL (миллионы элементов или глубокая вложенность) — он повреждён или подделан")
	}
	return nil
}

func (a *App) backupDir() string {
	s := a.Settings()
	if d := strings.TrimSpace(s.DataBackupDir); d != "" {
		return d
	}
	return filepath.Join(a.dir, "backups")
}

// CreateBackup writes a backup file and removes old ones.
func (a *App) CreateBackup(reason string) (string, error) {
	a.mu.RLock()
	d := *a.data
	d.Clients = a.data.Clients
	inc := append([]*Incident(nil), a.incidents...)
	pwd := a.data.Settings.DataBackupPassword
	keep := a.data.Settings.DataBackupKeep
	payload := backupPayload{Version: 1, App: version.Version, Created: time.Now(), Data: &d, Incidents: inc}
	plain, err := json.Marshal(payload)
	a.mu.RUnlock()
	if err != nil {
		return "", err
	}
	sealed, err := sealBackup(plain, pwd)
	if err != nil {
		return "", err
	}
	dir := a.backupDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("папка копий недоступна: %v", err)
	}
	name := "Zentrix CSL-" + time.Now().Format("2006-01-02_15-04") + bakExt
	path := filepath.Join(dir, name)
	if err := writeFileAtomic(path, sealed); err != nil {
		return "", err
	}
	a.mu.Lock()
	a.lastBackup = time.Now()
	a.lastBackupErr = ""
	a.mu.Unlock()
	pruneBackups(dir, keep)
	log.Printf("резервная копия базы (%s): %s", reason, path)
	return path, nil
}

// BackupFile describes an existing backup.
type BackupFile struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	Time      time.Time `json:"time"`
	Encrypted string    `json:"encrypted"` // password, windows, none
}

func listBackups(dir string) []BackupFile {
	out := []BackupFile{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		n := e.Name()
		low := strings.ToLower(n)
		if e.IsDir() || !(strings.HasSuffix(low, bakExt) || (strings.HasPrefix(low, "netmonitor-backup") && strings.HasSuffix(low, ".json"))) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		bf := BackupFile{Name: n, Path: filepath.Join(dir, n), Size: info.Size(), Time: info.ModTime(), Encrypted: "none"}
		if f, err := os.Open(bf.Path); err == nil {
			head := make([]byte, len(bakMagic)+1)
			if k, _ := io.ReadFull(f, head); k == len(head) && string(head[:len(bakMagic)]) == bakMagic {
				if head[len(bakMagic)] == 'P' {
					bf.Encrypted = "password"
				} else {
					bf.Encrypted = "windows"
				}
			}
			f.Close()
		}
		out = append(out, bf)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	return out
}

func pruneBackups(dir string, keep int) {
	if keep < 1 {
		return
	}
	var auto []BackupFile
	for _, b := range listBackups(dir) {
		// 1.0.193: дампы с брендом Zentrix CSL и прежним префиксом «NetMonitor-»
		if strings.HasSuffix(strings.ToLower(b.Name), bakExt) &&
			(strings.HasPrefix(b.Name, "Zentrix CSL-") || strings.HasPrefix(b.Name, "NetMonitor-")) {
			auto = append(auto, b)
		}
	}
	for i := keep; i < len(auto); i++ {
		os.Remove(auto[i].Path)
	}
}

// restorePayload replaces the database with the backup content. remote: the
// request came from another administrator's workstation — then the settings
// only the administrator at this computer may change are kept (A-24: a
// backup file from a workstation would otherwise add workstations with full
// rights, name the Winbox program or change the standby server).
func (a *App) restorePayload(p *backupPayload, remote bool) {
	a.mu.Lock()
	saveData(a.dir, a.data)
	if b, err := os.ReadFile(filepath.Join(a.dir, "data.json")); err == nil {
		os.WriteFile(filepath.Join(a.dir, "data.before-restore-"+time.Now().Format("20060102-150405")+".json"), b, 0600)
	}
	old := a.data.Settings
	d := p.Data
	// keep machine-specific values of this installation
	d.Settings.GUIToken = old.GUIToken
	if remote {
		localOnlySettings(&d.Settings, old)
		d.Settings.SecFilters = cleanImportedFilters(d.Settings.SecFilters)
	}
	if d.Settings.GUIPort == 0 {
		d.Settings.GUIPort = old.GUIPort
	}
	for _, c := range d.Clients {
		if c.Secrets == "" && c.SecretsEnc != "" {
			c.Secrets = unprotect(c.SecretsEnc)
		}
		for _, h := range c.Hosts {
			if h.Password == "" && h.PasswordEnc != "" {
				h.Password = unprotect(h.PasswordEnc)
			}
			migrateHost(h)
		}
	}
	if d.Settings.DataBackupPassword == "" && d.Settings.DataBackupPasswordEnc != "" {
		d.Settings.DataBackupPassword = unprotect(d.Settings.DataBackupPasswordEnc)
	}
	if d.Settings.IdecoPass == "" && d.Settings.IdecoPassEnc != "" {
		d.Settings.IdecoPass = unprotect(d.Settings.IdecoPassEnc)
	}
	// секреты под DPAPI (keystore.go, 1.0.274): копии 1.0.274+ содержат их
	// открытыми (копия сама зашифрована), старый data.json — под DPAPI
	openDataSecrets(d)
	keepSecretEnc(&d.Settings, old) // для GUIToken/TOTP и т.п. — свои
	for _, c := range d.Clients {
		c.AgentKeyEnc = ""
		if c.AgentKey == "" {
			c.AgentKey = newKey()
		}
		scrubBackupEnc(c)
	}
	if d.Version < dataVersion {
		d.Version = dataVersion
	}
	fixSettings(&d.Settings)
	a.data = d
	for _, al := range a.alerts {
		if al.Active {
			a.resolveLocked(al.Key, "", true)
		}
	}
	a.status = map[string]*HostStatus{}
	if p.Incidents != nil {
		a.incidents = p.Incidents
	}
	msg := "Копия от " + p.Created.Local().Format("02.01.2006 15:04")
	if remote {
		msg += ". Восстановлено с рабочего места: рабочие места, путь к Winbox и настройки резервного сервера оставлены прежними"
	}
	a.logLocked("info", "", "База восстановлена из резервной копии", msg)
	running := a.agentSrv != nil
	a.mu.Unlock()
	a.requestSave()
	a.requestIncSave()
	if running {
		a.restartAgentServer()
	}
	a.restartPushServer() // ключи и телефоны — из восстановленной базы (push.go)
	a.wake()
}

// dataBackupCheck runs the scheduled backup (called every minute).
func (a *App) dataBackupCheck(now time.Time) {
	a.mu.RLock()
	s := a.data.Settings
	last := a.lastBackup
	busy := a.backupBusy
	a.mu.RUnlock()
	if !s.DataBackupEnabled || busy {
		return
	}
	if last.IsZero() {
		// find the newest automatic copy on disk
		if l := listBackups(a.backupDir()); len(l) > 0 {
			last = l[0].Time
		}
		a.mu.Lock()
		a.lastBackup = last
		if last.IsZero() {
			a.lastBackup = now.Add(-time.Duration(s.DataBackupHours)*time.Hour + 10*time.Minute) // first copy 10 min after start
		}
		a.mu.Unlock()
		return
	}
	if now.Sub(last) < time.Duration(s.DataBackupHours)*time.Hour {
		return
	}
	a.mu.Lock()
	a.backupBusy = true
	a.lastBackup = now // do not retry every minute on errors
	a.mu.Unlock()
	go func() {
		_, err := a.CreateBackup("по расписанию")
		a.mu.Lock()
		a.backupBusy = false
		if err != nil {
			a.lastBackupErr = err.Error()
			a.raiseLocked(alertSpec{Key: "local:databackup", Severity: "warning", Title: "Не удалось создать резервную копию базы Zentrix CSL",
				Message: err.Error() + ". Проверьте папку копий в настройках."})
		} else {
			a.resolveLocked("local:databackup", "Резервная копия базы создана", false)
		}
		a.mu.Unlock()
	}()
}

// ---------------------------------------------------------------- API

func (a *App) apiBackups(w http.ResponseWriter, r *http.Request, sub string) {
	switch {
	case sub == "" && r.Method == "GET":
		a.mu.RLock()
		sched, hours, on := a.lastBackup, a.data.Settings.DataBackupHours, a.data.Settings.DataBackupEnabled
		info := map[string]interface{}{"error": a.lastBackupErr}
		a.mu.RUnlock()
		files := listBackups(a.backupDir())
		info["dir"] = a.backupDir()
		info["files"] = files
		if len(files) > 0 {
			info["lastBackup"] = files[0].Time
		}
		if on && !sched.IsZero() && hours > 0 {
			info["nextBackup"] = sched.Add(time.Duration(hours) * time.Hour)
		}
		info["defaultDir"] = filepath.Join(a.dir, "backups")
		writeJSON(w, info)
	case sub == "create" && r.Method == "POST":
		path, err := a.CreateBackup("вручную")
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]string{"path": path})
	case sub == "restore" && r.Method == "POST":
		var req struct {
			Path     string `json:"path"`
			Data     []byte `json:"data"` // uploaded file (base64 in JSON)
			Password string `json:"password"`
			Preview  bool   `json:"preview"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		b := req.Data
		if req.Path != "" {
			// only files from the backup folder can be restored by path
			clean := filepath.Clean(req.Path)
			if !strings.EqualFold(filepath.Dir(clean), filepath.Clean(a.backupDir())) {
				writeErr(w, 400, "файл не из папки резервных копий")
				return
			}
			var err error
			if b, err = os.ReadFile(clean); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		p, err := openBackup(b, req.Password)
		if err != nil {
			code := 400
			if err == errBackupPassword {
				code = 401
			}
			writeErr(w, code, err.Error())
			return
		}
		if req.Preview {
			hosts := 0
			for _, c := range p.Data.Clients {
				hosts += len(c.Hosts)
			}
			writeJSON(w, map[string]interface{}{"created": p.Created, "app": p.App, "clients": len(p.Data.Clients), "hosts": hosts, "incidents": len(p.Incidents)})
			return
		}
		a.restorePayload(p, r.Header.Get("X-NM-Role") != "")
		writeJSON(w, map[string]bool{"ok": true})
	case sub == "open" && r.Method == "POST":
		dir := a.backupDir()
		os.MkdirAll(dir, 0700)
		openPath(dir)
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 404, "not found")
	}
}
