package agent

// WPI — установка программ из папки главного администратора (1.0.172).
//
// Папка с установщиками живёт на компьютере ГЛАВНОГО агента: панель шлёт ему
// команду wpi-list — он сканирует папку (*.msi/*.exe + контрольные суммы,
// необязательный wpi.json с тихими аргументами) и отдаёт список панели.
// Каждый «⬇ Программы» на странице клиента: отмеченные программы + компьютеры →
// команда sw-install: целевой агент КАЧАЕТ файл у главного агента по локальной
// сети (реле, http, пин TLS) — панель файлы не хостит — верифицирует sha256,
// ставит молча (msiexec /qn, exe без оболочки) и сверяет установку со списком
// программ ПК (sw-scan / hasName).
//
// Аргумент wpi-list — папка; сохраняется на диске главного агента
// (wpi-folder.txt), чтобы отдавать файлы и после перезапуска.

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ——— папка программ (главный агент) ———

var (
	wpiMu     sync.Mutex
	wpiFolder string
	wpiLoaded bool
)

func wpiFolderFile() string { return filepath.Join(Dir(), "wpi-folder.txt") }

func getWPIFolder() string {
	wpiMu.Lock()
	defer wpiMu.Unlock()
	if !wpiLoaded {
		wpiLoaded = true
		if b, err := os.ReadFile(wpiFolderFile()); err == nil {
			wpiFolder = strings.TrimSpace(string(b))
		}
	}
	return wpiFolder
}

func setWPIFolder(p string) error {
	p = strings.TrimSpace(p)
	if p == "" {
		return fmt.Errorf("пустой путь к папке программ")
	}
	if len(p) > 300 || strings.ContainsAny(p, "\x00") {
		return fmt.Errorf("недопустимый путь к папке программ")
	}
	wpiMu.Lock()
	wpiFolder, wpiLoaded = p, true
	wpiMu.Unlock()
	if err := os.WriteFile(wpiFolderFile(), []byte(p), 0o600); err != nil {
		return fmt.Errorf("папка принята, но не сохранилась на диске: %v", err)
	}
	return nil
}

// ——— скан папки ———

// wpiProgram — программа из папки: файл, подпись и параметры тихой установки.
// SHA256 пинится в момент списка: если файл потом изменится, установка честно
// упадёт на сверке — «файл изменился, обновите список».
type wpiProgram struct {
	File    string   `json:"file"`
	Name    string   `json:"name,omitempty"`
	Size    int64    `json:"size,omitempty"`
	SHA256  string   `json:"sha256,omitempty"`
	Args    []string `json:"args,omitempty"`
	Success []int    `json:"success,omitempty"`
	Detect  string   `json:"detect,omitempty"`
}

type wpiFileJSON struct {
	Programs []wpiProgram `json:"programs"`
}

type wpiListJSON struct {
	Folder   string        `json:"folder"`
	Programs []wpiProgram  `json:"programs"`
	Notes    []string      `json:"notes,omitempty"`
}

// wpiListCmd — команда панели: запомнить папку и вернуть её опись.
func wpiListCmd(folder string) (string, error) {
	folder = strings.TrimSpace(folder)
	if err := setWPIFolder(folder); err != nil {
		return "", err
	}
	progs, notes, err := wpiScan(folder)
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(wpiListJSON{Folder: folder, Programs: progs, Notes: notes})
	return string(b), nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// wpiScan — *.msi/*.exe из папки + параметры из wpi.json. Ошибки по файлам
// собираются в notes (список всё равно показываем), папка недоступна — ошибка.
func wpiScan(folder string) ([]wpiProgram, []string, error) {
	st, err := os.Stat(folder)
	if err != nil {
		return nil, nil, fmt.Errorf("папка недоступна: %v", err)
	}
	if !st.IsDir() {
		return nil, nil, fmt.Errorf("это не папка: %s", folder)
	}
	var notes []string
	byFile := map[string]wpiProgram{}
	if b, err := os.ReadFile(filepath.Join(folder, "wpi.json")); err == nil {
		var wf wpiFileJSON
		if err := json.Unmarshal(b, &wf); err != nil {
			notes = append(notes, "wpi.json не разобран: "+err.Error())
		} else {
			for _, p := range wf.Programs {
				f := strings.TrimSpace(p.File)
				if f == "" {
					continue
				}
				byFile[filepath.Base(f)] = p
			}
		}
	}
	ents, err := os.ReadDir(folder)
	if err != nil {
		return nil, notes, err
	}
	var out []wpiProgram
	seen := map[string]bool{}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".msi" && ext != ".exe" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			notes = append(notes, name+": "+err.Error())
			continue
		}
		sum, err := fileSHA256(filepath.Join(folder, name))
		if err != nil {
			notes = append(notes, name+": не прочитан: "+err.Error())
			continue
		}
		p := byFile[name]
		p.File = name
		if p.Name == "" {
			p.Name = strings.TrimSuffix(name, ext)
		}
		p.Size = info.Size()
		p.SHA256 = sum
		if ext == ".exe" && len(p.Args) == 0 {
			notes = append(notes, "в wpi.json нет тихих аргументов для "+name+" — установка может показать окно")
		}
		out = append(out, p)
		seen[name] = true
	}
	for f := range byFile {
		if !seen[f] {
			notes = append(notes, "в wpi.json указан файл, которого нет в папке: "+f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	if len(out) > 300 {
		out = out[:300]
		notes = append(notes, "программ больше 300 — показаны первые 300")
	}
	return out, notes, nil
}

// ——— раздача файлов (реле) ———

// serveWPIFile — отдать установщик целевому агенту: только базовое имя из
// папки, только *.msi/*.exe, никакого выхода наружу. Папка та же, что
// запомнил wpi-list (переживает перезапуск через wpi-folder.txt).
func serveWPIFile(w http.ResponseWriter, raw string) {
	name, err := url.PathUnescape(strings.TrimSpace(raw))
	if err != nil || name == "" {
		http.NotFound(w, nil)
		return
	}
	if filepath.Base(name) != name || strings.Contains(name, "..") ||
		strings.ContainsAny(name, `/\`) {
		http.NotFound(w, nil)
		return
	}
	ext := strings.ToLower(filepath.Ext(name))
	if ext != ".msi" && ext != ".exe" {
		http.NotFound(w, nil)
		return
	}
	folder := getWPIFolder()
	if folder == "" {
		http.Error(w, "папка программ не задана — обновите список в панели", http.StatusNotFound)
		return
	}
	p := filepath.Join(folder, name)
	if !strings.HasPrefix(filepath.Clean(p), filepath.Clean(folder)+string(os.PathSeparator)) {
		http.NotFound(w, nil)
		return
	}
	f, err := os.Open(p)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	w.Header().Set("Cache-Control", "no-store")
	io.Copy(w, f) // nolint:errcheck // клиент увидит обрыв и повторит
}

// ——— sw-install: скачать, проверить, поставить, сверить ———

// wpRun — запуск установщика: своя реализация в commands_windows.go и
// заглушка в commands_other.go; переменная — чтобы тесты подменяли.
var wpRun = runInstallerOS

type wpSpec struct {
	URL       string   `json:"url,omitempty"`
	ViaServer bool     `json:"viaServer,omitempty"`
	FP        string   `json:"fp,omitempty"`
	File      string   `json:"file"`
	SHA256    string   `json:"sha256"`
	Args      []string `json:"args,omitempty"`
	Success   []int    `json:"success,omitempty"`
	Detect    string   `json:"detect,omitempty"`
	Name      string   `json:"name,omitempty"`
}

// swInstall — очередь установок: каждая программа качается, сверяется по
// sha256, ставится и проверяется по описи. Строка результата каждой — в
// «Последних командах» у компьютера.
func swInstall(arg string, col *Collector) (string, error) {
	_ = col
	var in struct {
		Programs []wpSpec `json:"programs"`
	}
	if err := json.Unmarshal([]byte(arg), &in); err != nil || len(in.Programs) == 0 {
		return "", fmt.Errorf("неверная команда установки")
	}
	if len(in.Programs) > 20 {
		return "", fmt.Errorf("за раз ставим не больше 20 программ")
	}
	var lines []string
	fails := 0
	for _, sp := range in.Programs {
		label := strings.TrimSpace(sp.Name)
		if label == "" {
			label = sp.File
		}
		note, err := wpInstallOne(sp)
		if err != nil {
			fails++
			lines = append(lines, "✗ "+label+": "+err.Error())
		} else {
			lines = append(lines, "✓ "+label+": "+note)
		}
	}
	out := strings.Join(lines, "\n")
	if fails > 0 {
		return out, fmt.Errorf("не установилось %d из %d", fails, len(in.Programs))
	}
	return out, nil
}

func wpInstallOne(sp wpSpec) (string, error) {
	if sp.File == "" || filepath.Base(sp.File) != sp.File || strings.Contains(sp.File, "..") {
		return "", fmt.Errorf("недопустимое имя файла")
	}
	ext := strings.ToLower(filepath.Ext(sp.File))
	if ext != ".msi" && ext != ".exe" {
		return "", fmt.Errorf("устанавливаются только .msi и .exe")
	}
	sum := strings.ToLower(strings.ReplaceAll(sp.SHA256, ":", ""))
	if len(sum) != 64 {
		return "", fmt.Errorf("нет контрольной суммы файла — обновите список")
	}
	download := strings.TrimSpace(sp.URL)
	if sp.ViaServer {
		cfg, err := LoadConfig()
		if err != nil || cfg == nil || cfg.Server == "" {
			return "", fmt.Errorf("не настроен адрес сервера для скачивания")
		}
		download = strings.TrimRight(cfg.Server, "/") + "/api/v1/wpi/file/" + url.PathEscape(sp.File)
		if sp.FP == "" {
			sp.FP = cfg.Fingerprint
		}
	}
	if download == "" {
		return "", fmt.Errorf("нет ссылки на файл установки")
	}
	if !strings.HasPrefix(download, "http://") && !strings.HasPrefix(download, "https://") {
		return "", fmt.Errorf("недопустимая ссылка на файл")
	}
	if strings.HasPrefix(download, "https://") && strings.TrimSpace(sp.FP) == "" {
		// без отпечатка не качаем: доверенный сервер должен уже быть известен
		// (отчёт прошёл через него), TOFU-сохранение здесь недопустимо
		return "", fmt.Errorf("неизвестен отпечаток сервера — обновите список программ")
	}
	dst := filepath.Join(os.TempDir(), "nm-wpi-"+sp.File)
	defer os.Remove(dst)
	if err := wpiDownload(download, sp.FP, sum, dst); err != nil {
		return "", err
	}
	if err := wpiCheckHeader(dst); err != nil {
		return "", err
	}
	success := sp.Success
	if len(success) == 0 {
		if ext == ".msi" {
			success = []int{0, 3010} // 3010 — «перезагрузите»
		} else {
			success = []int{0}
		}
	}
	code, out, runErr := wpRun(dst, sp.Args)
	ok := false
	for _, c := range success {
		if c == code {
			ok = true
			break
		}
	}
	if !ok || runErr != nil {
		msg := fmt.Sprintf("код %d", code)
		if t := strings.TrimSpace(out); t != "" {
			if len(t) > 1500 {
				t = t[len(t)-1500:]
			}
			msg += "\n" + t
		}
		if runErr != nil {
			msg += "\n" + runErr.Error()
		}
		return "", fmt.Errorf("%s", msg)
	}
	// сверка с описью ПК: список обновляет sw-scan, опрос — до 45 секунд
	if sp.Detect != "" && swMon != nil {
		swMon.requestScan()
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) {
			if swMon.hasName(sp.Detect) {
				return "установлено, найдено в описи", nil
			}
			time.Sleep(2 * time.Second)
		}
		return "установлено, но в описи пока не найдено — проверьте «Программы» через минуту", nil
	}
	return "установлено", nil
}

// pinnedHTTPClient — TLS с пином отпечатка (как Config.httpClient, но без
// TOFU): установщики качаем только с известного сертификата. Пустой отпечаток
// не пытаемся угадать — wpInstallOne отдаёт честную ошибку.
func pinnedHTTPClient(fp string, timeout time.Duration) *http.Client {
	want := strings.ToLower(strings.ReplaceAll(fp, ":", ""))
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSHandshakeTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("сервер не предоставил сертификат")
				}
				sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
				if got := hex.EncodeToString(sum[:]); got != want {
					return fmt.Errorf("отпечаток сертификата сервера не совпадает (ожидался %s…, получен %s…). Возможна подмена сервера", fpShort(want), fpShort(got))
				}
				return nil
			},
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// wpiDownload — скачать файл и сверить sha256 (обязательно: список может
// измениться — несовпадение честная ошибка, не «примерно то же»).
func wpiDownload(rawURL, fp, wantSum, dst string) error {
	client := &http.Client{Timeout: 30 * time.Minute}
	if strings.HasPrefix(rawURL, "https://") {
		client = pinnedHTTPClient(fp, 30*time.Minute)
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ZentrixCSL-Agent")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("не скачался файл: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("не скачался файл: HTTP %d", resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), resp.Body)
	f.Close()
	if err != nil {
		return fmt.Errorf("передача файла оборвалась: %v", err)
	}
	if n == 0 {
		return fmt.Errorf("пришёл пустой файл")
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantSum {
		return fmt.Errorf("файл изменился после списка (контрольная сумма не совпала) — обновите список программ")
	}
	return nil
}

// wpiCheckHeader — MZ у exe, OLE-CFB у msi: заодно не ставим «просто так
// подписанные» скачанные мусорины, пришедшие под видом установщика.
func wpiCheckHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [8]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return fmt.Errorf("файл слишком короткий")
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".exe":
		if hdr[0] != 'M' || hdr[1] != 'Z' {
			return fmt.Errorf("это не Windows-программа (нет сигнатуры MZ)")
		}
	case ".msi":
		ole := []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}
		for i := range ole {
			if hdr[i] != ole[i] {
				return fmt.Errorf("это не Windows-установщик (нет сигнатуры MSI)")
			}
		}
	}
	return nil
}
