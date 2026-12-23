package admin

import (
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
)

// ---------------------------------------------------------------- AI-канал (1.0.135)
//
// Расширение Chrome (extension/) опрашивает панель, открывает Google в режиме
// ИИ с текстом ошибки и возвращает рекомендации — они показываются прямо в
// ошибке. Наружу (в Google) уходит ТОЛЬКО текст ошибки или сам скрипт
// задания планировщика — без клиентов, узлов и прочего контекста.

// AIReq — одна задача канала: error (текст ошибки из тревоги), script
// (скрипт задания на анализ ИИ), vt (тот же файл — на проверку в
// VirusTotal) или report (разбор заражения хоста целиком, aireport.go);
// script и vt запрашиваются у агента командой script-get.
type AIReq struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`           // error | script | vt | report
	Ref     string    `json:"ref,omitempty"`  // id тревоги или «script:<путь>»
	Text    string    `json:"text,omitempty"` // готовый текст для Google
	AgentID string    `json:"agentId,omitempty"`
	Path    string    `json:"path,omitempty"`
	CmdID   string    `json:"cmdId,omitempty"`
	State   string    `json:"state"` // ready | wait-script | sent | done | failed
	Created time.Time `json:"created"`
	Picked  time.Time `json:"-"`
	Tries   int       `json:"tries,omitempty"` // автоповтор после отказа Google (1.0.251)
}

const aiQueueMax = 50

// aiTaskTTL — сколько живёт неотправленная задача (1.0.188). Пока расширение
// не могло подключиться (панель слушала 127.0.0.1), очередь копила нажатия
// неделями; после починки канала панель «стреляла» всем накопленным хвостом —
// вкладки Google открывались сами каждые пару минут, хотя ничего не
// отправляли. Просроченные задачи (старше часа) не выдаются — помечаются
// failed при первом же опросе очереди.
const aiTaskTTL = time.Hour

// aiCORS: расширение живёт на chrome-extension:// — отражаем Origin его
// запросов; OPTIONS (CORS-preflight) отвечаем сами и без тела.
func aiCORS(w http.ResponseWriter, r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" {
		w.Header().Set("Access-Control-Allow-Origin", o)
		w.Header().Set("Vary", "Origin")
	}
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	// 1.0.193: расширения до 1.0.192 шлют прежний заголовок X-NetMonitor —
	// принимаются оба (регрессия канала ИИ после брендирования)
	w.Header().Set("Access-Control-Allow-Headers", "X-ZentrixCSL, X-NetMonitor, Content-Type")
	return r.Method == http.MethodOptions
}

func aiPOSTOK(r *http.Request) bool {
	// 1.0.193: прежний заголовок X-NetMonitor (расширения до 1.0.192) принимается
	return r.Method == http.MethodPost && (r.Header.Get("X-ZentrixCSL") == "1" || r.Header.Get("X-NetMonitor") == "1")
}

// apiAIAsk: POST {kind:"error", text, ref} или {kind:"script"|"vt", agentId, path}.
// Для script сервер сам запрашивает скрипт у агента (script-get) и ставит
// задачу в очередь, когда текст получен.
func (a *App) apiAIAsk(w http.ResponseWriter, r *http.Request) {
	if aiCORS(w, r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !aiPOSTOK(r) {
		writeErr(w, 403, "csrf")
		return
	}
	var in struct {
		Kind    string `json:"kind"`
		Text    string `json:"text"`
		Ref     string `json:"ref"`
		AgentID string `json:"agentId"`
		Path    string `json:"path"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in.Kind, in.Ref = strings.TrimSpace(in.Kind), strings.TrimSpace(in.Ref)
	if in.Kind != "error" && in.Kind != "script" && in.Kind != "vt" {
		writeErr(w, 400, "kind: error, script или vt")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// одна живая задача на ref: повторный клик заменяет старую
	for i, q := range a.ai {
		if in.Ref != "" && q.Ref == in.Ref && (q.State == "ready" || q.State == "wait-script" || q.State == "sent") {
			a.ai = append(a.ai[:i], a.ai[i+1:]...)
			break
		}
	}
	q := &AIReq{ID: newID(), Kind: in.Kind, Ref: in.Ref, State: "ready", Created: time.Now()}
	if in.Kind == "error" {
		q.Text = trimRunes(strings.TrimSpace(in.Text), 4000)
		if q.Text == "" {
			writeErr(w, 400, "пустой текст ошибки")
			return
		}
	} else {
		q.AgentID, q.Path = strings.TrimSpace(in.AgentID), cleanScriptArg(in.Path)
		if q.AgentID == "" || q.Path == "" {
			writeErr(w, 400, "нужны agentId и path")
			return
		}
		if q.Ref == "" {
			if q.Kind == "vt" {
				q.Ref = "vt:" + q.Path
			} else {
				q.Ref = "script:" + q.Path
			}
		}
		cl, err := a.queueCommandLocked(q.AgentID, "script-get", q.Path)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		q.CmdID, q.State = cl.ID, "wait-script"
	}
	a.ai = append(a.ai, q)
	if len(a.ai) > aiQueueMax {
		a.ai = a.ai[len(a.ai)-aiQueueMax:]
	}
	writeJSON(w, map[string]interface{}{"ok": true, "id": q.ID, "state": q.State})
}

// apiAIPending: GET — расширение забирает готовую задачу. После выдачи
// (state=sent) не отдаём повторно 3 минуты — если вкладка не открылась,
// задача возвращается в очередь.
// aiExtAddr — адрес панели, доступный с других компьютеров: PublicAddress
// из настроек (по нему ходят агенты), затем VPN-адаптеры (Radmin — первым),
// затем первый LAN IPv4; 127.0.0.1 — последний запас.
func aiExtAddr(pub string, vpns []vpn.Adapter, lanIPs []string, host string) string {
	if pub != "" {
		return pub
	}
	for _, ad := range vpns {
		if ad.Kind == "radmin" {
			return ad.IP
		}
	}
	if len(vpns) > 0 {
		return vpns[0].IP
	}
	if len(lanIPs) > 0 {
		return lanIPs[0]
	}
	return host
}

// lanIPv4s — IPv4-адреса включённых не-loopback адаптеров этого компьютера.
func lanIPv4s() []string {
	ifs, _ := net.Interfaces()
	var out []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, sa := range addrs {
			if n, ok := sa.(*net.IPNet); ok {
				if v := n.IP.To4(); v != nil {
					out = append(out, v.String())
				}
			}
		}
	}
	return out
}

// aiExtURL — ссылка для настроек расширения Zentrix CSL ИИ: адрес, доступный
// с других компьютеров (см. aiExtAddr), + токен ?t=…. guiURL построен от
// адреса прослушивания (127.0.0.1 при 0.0.0.0:порт) — он работает только на
// самой машине панели, а расширение часто настраивают с другого компьютера:
// трей копировал 127.0.0.1, и на клиентах расширение не подключалось.
func (a *App) aiExtURL() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.aiExtURLLocked()
}

// aiExtURLLocked: то же под уже взятым a.mu (stateJSONFor, трею нужен RLock).
func (a *App) aiExtURLLocked() string {
	gui, token := a.guiURL, a.data.Settings.GUIToken
	pub := a.data.Settings.PublicAddress
	host, port := "127.0.0.1", ""
	if u, err := url.Parse(gui); err == nil {
		host, port = u.Hostname(), u.Port()
	}
	addr := aiExtAddr(pub, vpn.Detect(), lanIPv4s(), host)
	if port != "" {
		addr = net.JoinHostPort(addr, port)
	}
	return "http://" + addr + "/?t=" + token
}

func (a *App) apiAIPending(w http.ResponseWriter, r *http.Request) {
	if aiCORS(w, r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	// просрочка (1.0.188): задача старше aiTaskTTL, которую расширение так и
	// не забрало (или ответ на неё не вернулся), не выдаётся — иначе хвост
	// старых нажатий открывает Google сам
	for _, q := range a.ai {
		if aiTaskAlive(q) && now.Sub(q.Created) > aiTaskTTL {
			q.State = "failed"
		}
	}
	// расширение живо — панель покажет «на связи» и объяснит, где цепочка
	// оборвалась, если ответ так и не придёт (диагностика 1.0.171)
	a.aiExtSeen = now
	for _, q := range a.ai {
		if q.State == "sent" && now.Sub(q.Picked) > 3*time.Minute {
			q.State = "ready"
		}
	}
	for _, q := range a.ai {
		if q.State != "ready" {
			continue
		}
		q.State, q.Picked = "sent", now
		if q.Kind == "vt" {
			writeJSON(w, map[string]string{"id": q.ID, "kind": "vt", "name": filepath.Base(q.Path), "content": q.Text})
			return
		}
		prompt := q.Text
		if q.Kind == "script" {
			// 1.0.191: та же переформулировка «без команд боту» (Google ИИ-режим
			// отклонял «Проанализируй… найди…» чаще, чем вопрос-форму)
			prompt = "Проверьте скрипт задания планировщика Windows: нет ли в нём вредоносной логики, ошибок и опасных вызовов, и что стоит исправить. Скрипт:\n\n" + q.Text
		}
		writeJSON(w, map[string]string{"id": q.ID, "kind": q.Kind, "prompt": prompt})
		return
	}
	writeJSON(w, map[string]string{})
}

// aiTaskAlive: задача, которую ещё можно выдать/отменить.
func aiTaskAlive(q *AIReq) bool {
	return q.State == "ready" || q.State == "wait-script" || q.State == "sent"
}

// apiAIClear: POST — очистить очередь: все живые задачи помечаются failed,
// Google больше не откроется по накопленному хвосту. Работает и из панели
// (cookie), и из настроек расширения (?t=, X-ZentrixCSL).
func (a *App) apiAIClear(w http.ResponseWriter, r *http.Request) {
	if aiCORS(w, r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !aiPOSTOK(r) {
		writeErr(w, 403, "csrf")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, q := range a.ai {
		if aiTaskAlive(q) {
			q.State = "failed"
			n++
		}
	}
	writeJSON(w, map[string]interface{}{"ok": true, "cleared": n})
}

// apiAIResult: POST {id, answer, ok} — рекомендации из Chrome. Ответ
// сохраняется по ref (id тревоги) и уходит в state: ошибка показывает его
// прямо у себя.
func (a *App) apiAIResult(w http.ResponseWriter, r *http.Request) {
	if aiCORS(w, r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !aiPOSTOK(r) {
		writeErr(w, 403, "csrf")
		return
	}
	var in struct {
		ID     string `json:"id"`
		Answer string `json:"answer"`
		OK     bool   `json:"ok"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, q := range a.ai {
		if q.ID != in.ID {
			continue
		}
		if in.OK && strings.TrimSpace(in.Answer) != "" {
			q.State = "done"
			if q.Ref != "" {
				if a.data.AIMap == nil {
					a.data.AIMap = map[string]string{}
				}
				// отчёт разбора длиннее обычного ответа: content.js отдаёт
				// из Google до 12000 знаков
				limit := 8000
				if q.Kind == "report" {
					limit = 12000
				}
				a.data.AIMap[q.Ref] = trimRunes(strings.TrimSpace(in.Answer), limit)
				a.requestSave()
			}
		} else if q.Kind == "report" && q.Tries < 1 && time.Since(q.Created) < aiTaskTTL {
			// 1.0.251: Google ИИ-режим отказывает спорадически («Не удается
			// дать ответ…», владелец: «очень часто выдаёт ошибку») — один
			// автоматический повтор прежде чем показывать ошибку.
			q.Tries++
			q.State, q.Picked = "ready", time.Time{}
		} else {
			q.State = "failed"
		}
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	writeErr(w, 404, "задача не найдена (панель перезапускалась?)")
}

// aiScriptDoneLocked: агент прислал скрипт (script-get) — текст готов.
// Вызывается под a.mu (storeResultsLocked).
func (a *App) aiScriptDoneLocked(cmdID, output string, ok bool) {
	for _, q := range a.ai {
		if q.CmdID != cmdID || q.State != "wait-script" {
			continue
		}
		if !ok || strings.TrimSpace(output) == "" {
			q.State = "failed"
			return
		}
		q.Text, q.State = output, "ready"
		return
	}
}

// aiStateLocked — часть stateJSONFor (под a.mu.RLock): ответы по ошибкам и
// счётчик очереди.
func (a *App) aiStateLocked() map[string]interface{} {
	ans := a.data.AIMap
	if ans == nil {
		ans = map[string]string{}
	}
	n := 0
	states := map[string]string{}
	for _, q := range a.ai {
		switch q.State {
		case "ready", "wait-script", "sent":
			n++
			if q.Ref != "" {
				states[q.Ref] = q.State
			}
		case "failed":
			if q.Ref != "" {
				states[q.Ref] = q.State
			}
		}
	}
	// extSeen — когда расширение последний раз забирало очередь (мс Date.now()
	// в панели): 0 = ещё не опрашивало. Панель по этому полю говорит
	// «расширение на связи» или «не опрашивает — проверьте настройки».
	var ext int64
	if !a.aiExtSeen.IsZero() {
		ext = a.aiExtSeen.UnixMilli()
	}
	// legends — расшифровка обезличенных номеров отчётов (ainames.go):
	// показывается в панели под ответом ИИ, в Google не отправлялась.
	legs := a.data.AILegend
	if legs == nil {
		legs = map[string]string{}
	}
	return map[string]interface{}{"answers": ans, "queued": n, "states": states, "extSeen": ext, "legends": legs}
}

// aiStateForLocked: состояние канала для /api/state. Ссылка extLink (адрес
// панели + токен) отдаётся только рабочим местам с полными правами — «только
// просмотр» токен панели не должен видеть; расширение настраивают из
// Настроек → «Программа» (кнопки копирования), в том числе с другого
// компьютера, где панель открыта в браузере.
func (a *App) aiStateForLocked(viewer bool) map[string]interface{} {
	st := a.aiStateLocked()
	if !viewer {
		// ссылки с токеном для настроек расширения (Настройки → «Программа»):
		// локальная — всегда работает на машине панели (внешний адрес из
		// настроек с неё же часто недоступен — NAT), сетевая — с других
		st["localLink"] = a.guiURL
		st["extLink"] = a.aiExtURLLocked()
	}
	return st
}

// apiAIPing: GET — проверка связи из настроек расширения (ничего не выдаёт
// из очереди, в отличие от pending).
func (a *App) apiAIPing(w http.ResponseWriter, r *http.Request) {
	if aiCORS(w, r) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	a.mu.Lock()
	a.aiExtSeen = time.Now()
	n := 0
	for _, q := range a.ai {
		if q.State == "ready" || q.State == "wait-script" || q.State == "sent" {
			n++
		}
	}
	a.mu.Unlock()
	writeJSON(w, map[string]interface{}{"ok": true, "queued": n})
}
