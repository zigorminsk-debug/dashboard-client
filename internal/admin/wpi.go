package admin

// WPI — установка программ из папки главного агента (1.0.172).
//
// Панель файлы не хостит: папка с установщиками живёт на компьютере главного
// агента клиента. Цепочка:
//
//	«Обновить список» → команда wpi-list главному → агент сканирует папку
//	(файлы + sha256 + wpi.json) → результат в кэш (wpiStoreLocked) →
//	вкладка «⬇ Программы»: чекбоксы программ и компьютеров →
//	POST clients/<id>/wpi/install → команда sw-install на каждый компьютер:
//	целевой агент качает файл у главного по локальной сети (реле, пин TLS),
//	верифицирует sha256, ставит молча и сверяет установку с описью ПК.
//
// Спека установки (что именно ставить и откуда качать) собирается ТОЛЬКО
// здесь, сервер-сайд, из кэша списка: UI присылает лишь имена файлов и
// компьютеров — аргумент извне не подделывается.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// wpiProgram — строка списка папки (зеркало agent/wpi.go, те же json-ключи).
type wpiProgram struct {
	File    string   `json:"file"`
	Name    string   `json:"name,omitempty"`
	Size    int64    `json:"size,omitempty"`
	SHA256  string   `json:"sha256,omitempty"`
	Args    []string `json:"args,omitempty"`
	Success []int    `json:"success,omitempty"`
	Detect  string   `json:"detect,omitempty"`
}

// wpiSpec — спека одной установки в аргументе sw-install (agent/wpi.go).
type wpiSpec struct {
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

// wpiCache — последний успешный (или ошибочный) список папки клиента.
type wpiCache struct {
	At       time.Time
	Programs []wpiProgram
	Notes    []string
	Err      string
}

// wpiStoreLocked — результат команды wpi-list в кэш (storeResultsLocked).
// Ошибка агента тоже важна: папка не найдена, нет прав — UI покажет текст.
func (a *App) wpiStoreLocked(clientID, out string, ok bool) {
	if clientID == "" {
		return
	}
	if a.wpi == nil {
		a.wpi = map[string]*wpiCache{}
	}
	if !ok {
		a.wpi[clientID] = &wpiCache{At: time.Now(), Err: trimRunes(out, 500)}
		return
	}
	var parsed struct {
		Folder   string        `json:"folder"`
		Programs []wpiProgram  `json:"programs"`
		Notes    []string      `json:"notes"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		a.wpi[clientID] = &wpiCache{At: time.Now(), Err: "не удалось разобрать список: " + err.Error()}
		return
	}
	a.wpi[clientID] = &wpiCache{At: time.Now(), Programs: parsed.Programs, Notes: parsed.Notes}
}

// wpiMainLocked — главный агент клиента, с которого панель и просит список и
// который раздаёт файлы: слушает порт для агентов сети и умеет команды WPI.
// Текст «почему не подходит» — для админа (как installMainLocked).
func (a *App) wpiMainLocked(c *Client) (*AgentRec, string) {
	if c == nil {
		return nil, "клиент не найден"
	}
	ags := a.clientAgentsLocked(c.ID)
	if len(ags) == 0 {
		return nil, "у клиента пока нет агентов"
	}
	noRelay, oldVer := 0, 0
	firstOld := ""
	for _, r := range ags {
		if r.Report == nil {
			continue
		}
		st := relayStateOf(r)
		if st == nil || !st.Listening || st.Fingerprint == "" {
			noRelay++
			continue
		}
		if !agentCanWPI(r.Report.AgentVersion) {
			oldVer++
			if firstOld == "" {
				firstOld = r.Hostname + " (" + r.Report.AgentVersion + ")"
			}
			continue
		}
		return r, ""
	}
	if oldVer > 0 {
		return nil, "главный агент " + firstOld + " старый — нужен " + minWPI + " и новее, обновите агента"
	}
	if noRelay > 0 {
		return nil, "у главного агента не открыт порт для агентов сети — откройте «Агент мониторинга» → «Сделать главным» и проверьте, что порт слушается"
	}
	return nil, "нет главного агента с открытым портом для агентов сети"
}

// wpiCheckInstallArg — форма аргумента sw-install в очереди (queueLocked).
// Содержимое собирает только apiClientWPIInstall из кэша списка; здесь —
// чтобы мусор и чужие URL не попали в очередь даже при ручном вызове API.
func wpiCheckInstallArg(arg string) error {
	if len(arg) > 400000 {
		return fmt.Errorf("слишком большой список установки")
	}
	var in struct {
		Programs []wpiSpec `json:"programs"`
	}
	if err := json.Unmarshal([]byte(arg), &in); err != nil {
		return fmt.Errorf("неверный формат команды установки")
	}
	if len(in.Programs) == 0 || len(in.Programs) > 20 {
		return fmt.Errorf("в команде установки от 1 до 20 программ")
	}
	for _, p := range in.Programs {
		if p.File == "" || filepath.Base(p.File) != p.File || strings.Contains(p.File, "..") {
			return fmt.Errorf("недопустимое имя файла %q", p.File)
		}
		if len(p.SHA256) != 64 {
			return fmt.Errorf("нет контрольной суммы файла %s", p.File)
		}
		if !p.ViaServer && p.URL == "" {
			return fmt.Errorf("нет ссылки на файл %s", p.File)
		}
	}
	return nil
}

// apiClientWPI — GET clients/<id>/wpi: папка из настроек, кэш последнего
// списка и главный агент (или почему его нет — текст для UI).
func (a *App) apiClientWPI(w http.ResponseWriter, id string) {
	a.mu.RLock()
	c := a.findClient(id)
	if c == nil {
		a.mu.RUnlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	out := map[string]interface{}{"folder": strings.TrimSpace(c.WPIFolder)}
	if cache := a.wpi[id]; cache != nil {
		out["at"] = cache.At.UTC().Format(time.RFC3339)
		out["programs"] = cache.Programs
		out["notes"] = cache.Notes
		out["err"] = cache.Err
	}
	main, why := a.wpiMainLocked(c)
	if main != nil {
		out["main"] = main.Hostname
		out["mainId"] = main.ID
	} else {
		out["mainWhy"] = why
	}
	a.mu.RUnlock()
	writeJSON(w, out)
}

// apiClientWPIRefresh — POST clients/<id>/wpi/refresh: команда wpi-list
// главному агенту; панель дальше просто поллит GET и ждёт новый at.
func (a *App) apiClientWPIRefresh(w http.ResponseWriter, r *http.Request, id string) {
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "недостаточно прав")
		return
	}
	a.mu.Lock()
	c := a.findClient(id)
	if c == nil {
		a.mu.Unlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	folder := strings.TrimSpace(c.WPIFolder)
	if folder == "" {
		a.mu.Unlock()
		writeErr(w, 400, "укажите папку с программами в настройках клиента")
		return
	}
	main, why := a.wpiMainLocked(c)
	if main == nil {
		a.mu.Unlock()
		writeErr(w, 400, why)
		return
	}
	mainName := main.Hostname
	cl, err := a.queueCommandLocked(main.ID, "wpi-list", folder)
	a.mu.Unlock()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.requestAgentSave()
	writeJSON(w, map[string]interface{}{"ok": true, "main": mainName, "command": cl})
}

// apiClientWPIInstall — POST clients/<id>/wpi/install {files, agents}:
// очередь sw-install на каждый выбранный компьютер. Спека (url/viaServer,
// fp, sha256, args, success, detect) собирается здесь из кэша списка —
// UI отправляет только имена файлов и компьютеров.
func (a *App) apiClientWPIInstall(w http.ResponseWriter, r *http.Request, id string) {
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "недостаточно прав")
		return
	}
	var in struct {
		Files  []string `json:"files"`
		Agents []string `json:"agents"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(in.Files) == 0 || len(in.Files) > 20 {
		writeErr(w, 400, "отметьте от 1 до 20 программ")
		return
	}
	if len(in.Agents) == 0 || len(in.Agents) > 50 {
		writeErr(w, 400, "отметьте от 1 до 50 компьютеров")
		return
	}

	a.mu.Lock()
	c := a.findClient(id)
	if c == nil {
		a.mu.Unlock()
		writeErr(w, 404, "клиент не найден")
		return
	}
	cache := a.wpi[id]
	if cache == nil || len(cache.Programs) == 0 {
		a.mu.Unlock()
		writeErr(w, 400, "список программ пуст — нажмите «Обновить список»")
		return
	}
	base := map[string]wpiProgram{}
	for _, p := range cache.Programs {
		base[p.File] = p
	}
	for _, f := range in.Files {
		if _, ok := base[f]; !ok {
			a.mu.Unlock()
			writeErr(w, 400, "файла «"+f+"» нет в списке — обновите список")
			return
		}
	}
	main, why := a.wpiMainLocked(c)
	if main == nil {
		a.mu.Unlock()
		writeErr(w, 400, why)
		return
	}
	// URL прямой раздачи — для компьютеров, которые НЕ ходят через главного:
	// тогда у них свой путь до реле и свой отпечаток. Тем, кто за главным
	// (rec.RelayID == main.ID), адрес не нужен — они возьмут свой cfg.Server.
	mainURL, mainFP := "", ""
	if st := relayStateOf(main); st != nil && st.Listening && st.Fingerprint != "" &&
		strings.TrimSpace(main.RemoteAddr) != "" {
		host := strings.TrimSpace(main.RemoteAddr)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		mainURL = "https://" + host + ":" + strconv.Itoa(st.Port)
		mainFP = st.Fingerprint
	}
	mainName := main.Hostname
	mainID := main.ID

	type skip struct {
		Host string `json:"host"`
		Why  string `json:"why"`
	}
	var queued []string
	var skipped []skip
	for _, aid := range in.Agents {
		rec := a.agents[aid]
		if rec == nil || rec.ClientID != c.ID {
			skipped = append(skipped, skip{aid, "компьютер не найден у этого клиента"})
			continue
		}
		if rec.Report == nil || !agentCanWPI(rec.Report.AgentVersion) {
			ver := "нет отчётов"
			if rec.Report != nil {
				ver = rec.Report.AgentVersion
			}
			skipped = append(skipped, skip{rec.Hostname, "нужен агент " + minWPI + " и новее (у этого " + ver + ") — обновите агента"})
			continue
		}
		via := rec.RelayID != "" && rec.RelayID == mainID
		if !via && mainURL == "" {
			skipped = append(skipped, skip{rec.Hostname, "нет адреса главного агента для скачивания"})
			continue
		}
		specs := make([]wpiSpec, 0, len(in.Files))
		for _, f := range in.Files {
			p := base[f]
			sp := wpiSpec{
				File: p.File, SHA256: p.SHA256, Args: p.Args,
				Success: p.Success, Detect: p.Detect, Name: p.Name,
			}
			if via {
				sp.ViaServer = true // качает свой cfg.Server — это и есть главный
			} else {
				sp.URL = mainURL + "/api/v1/wpi/file/" + url.PathEscape(f)
				sp.FP = mainFP
			}
			specs = append(specs, sp)
		}
		payload, _ := json.Marshal(map[string]interface{}{"programs": specs})
		if _, err := a.queueCommandLocked(rec.ID, "sw-install", string(payload)); err != nil {
			skipped = append(skipped, skip{rec.Hostname, err.Error()})
			continue
		}
		queued = append(queued, rec.Hostname)
	}
	a.mu.Unlock()

	if len(queued) == 0 && len(skipped) > 0 {
		writeErr(w, 400, "не удалось поставить ни на одном компьютере: "+skipped[0].Why)
		return
	}
	a.requestAgentSave()
	writeJSON(w, map[string]interface{}{"queued": queued, "skipped": skipped, "main": mainName})
}
