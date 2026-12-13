package admin

import (
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Script control (1.0.128): the agent reports every script execution
// (kind=script, with the script path and the sha256 of its content); an
// entry of Settings.ScriptAllow silences the alert of the executions it
// covers — the journal and the «Скрипты» list keep them. Without an entry
// every new script raises its alert through the usual pipeline.

const (
	maxScriptAllow    = 200
	scriptAllowMaxLen = 300
)

// cleanScriptArg (1.0.149): путь для script-get и списка исключений должен
// быть абсолютным — в старых отчётах перед путём оказывались флаги («/d
// C:\…»), из-за чего агент отвечал «нужен полный путь к скрипту». Чистим
// и приём запроса, и список «Скрипты».
func cleanScriptArg(p string) string {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	// флаги перед путём: «/d C:\…», «/c /d C:\…»
	for {
		f, rest, ok := strings.Cut(p, " ")
		if !ok {
			break
		}
		f = strings.TrimSpace(f)
		if len(f) == 0 || len(f) > 4 || (f[0] != '/' && f[0] != '-') {
			break // не флаг — это уже путь (в нём могут быть пробелы)
		}
		p = strings.Trim(strings.TrimSpace(rest), `"'`)
	}
	if strings.HasPrefix(p, `\\`) {
		return p
	}
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return p // уже абсолютный путь
	}
	// флаги слиплись с путём: «-oC:\x\y.cmd» — берём от «X:\» до конца
	for i := 0; i+2 < len(p); i++ {
		c := p[i]
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && p[i+1] == ':' && (p[i+2] == '\\' || p[i+2] == '/') {
			return strings.Trim(strings.TrimSpace(p[i:]), `"'`)
		}
	}
	return p
}

// apiSecScripts: GET the list, POST {path, hash?, note} adds an exception,
// DELETE security/scripts/{id} removes it.
func (a *App) apiSecScripts(w http.ResponseWriter, r *http.Request, seg []string) {
	switch {
	case len(seg) == 2 && r.Method == "GET":
		a.mu.RLock()
		list := append([]report.ScriptAllow{}, a.data.Settings.ScriptAllow...)
		a.mu.RUnlock()
		writeJSON(w, map[string]interface{}{"scripts": list})
	case len(seg) == 2 && r.Method == "POST":
		var f report.ScriptAllow
		if err := readJSON(r, &f); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		f.Path = trimRunes(cleanScriptArg(f.Path), scriptAllowMaxLen)
		f.Hash = strings.ToLower(strings.TrimSpace(f.Hash))
		f.Note = cleanFilterText(f.Note)
		if f.Path == "" {
			writeErr(w, 400, "укажите путь к скрипту")
			return
		}
		// the matcher understands «*» only — reject what it would silently ignore
		if strings.ContainsAny(f.Path, "?[") {
			writeErr(w, 400, "в пути поддерживается только «*» (например C:\\Scripts\\*.ps1)")
			return
		}
		if f.Hash != "" {
			if len(f.Hash) != 64 {
				writeErr(w, 400, "хеш должен быть sha256 — 64 символа")
				return
			}
			if _, err := hex.DecodeString(f.Hash); err != nil {
				writeErr(w, 400, "хеш должен быть sha256 — 64 символа шестнадцатеричных цифр")
				return
			}
		}
		who, _ := url.QueryUnescape(r.Header.Get("X-NM-User"))
		a.mu.Lock()
		if len(a.data.Settings.ScriptAllow) >= maxScriptAllow {
			a.mu.Unlock()
			writeErr(w, 400, "исключений уже 200 — удалите ненужные")
			return
		}
		for _, x := range a.data.Settings.ScriptAllow {
			if strings.EqualFold(x.Path, f.Path) && strings.EqualFold(x.Hash, f.Hash) {
				a.mu.Unlock()
				writeErr(w, 400, "такое исключение уже есть")
				return
			}
		}
		f.ID, f.By, f.Created = newID(), who, time.Now().UTC()
		a.data.Settings.ScriptAllow = append(a.data.Settings.ScriptAllow, f)
		a.logLocked("info", "", "Скрипты: разрешён запуск «"+f.Path+"»",
			"Кто: "+orDash(who)+". "+orDash(f.Note)+" Без исключения каждый новый запуск этого скрипта поднимал бы тревогу.")
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, f)
	case len(seg) == 3 && r.Method == "DELETE":
		a.mu.Lock()
		list := a.data.Settings.ScriptAllow
		found := false
		for i, f := range list {
			if f.ID == seg[2] {
				a.data.Settings.ScriptAllow = append(list[:i:i], list[i+1:]...)
				found = true
				a.logLocked("info", "", "Скрипты: исключение «"+f.Path+"» удалено",
					"Следующий запуск этого скрипта снова поднимет тревогу.")
				break
			}
		}
		a.mu.Unlock()
		if !found {
			writeErr(w, 404, "исключение не найдено")
			return
		}
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 404, "not found")
	}
}
