package admin

// Подтверждение опасных действий на телефоне (1.0.274, просьба владельца
// «сделай всё, чтобы максимально защитить систему» после вопроса: что будет,
// если на главный компьютер попадёт вирус, собирающий пароли).
//
// Код Google Authenticator (totp.go) защищает от чужого доступа к панели, но
// его секрет лежит на том же компьютере, что и панель: программа-шпион,
// укравшая файл данных или cookie браузера, получает и вход, и секрет. Здесь
// второй фактор — ВНЕ компьютера: подключённый телефон. Сервер хранит только
// SHA-256 токена телефона (push.go), поэтому украденный файл данных не даёт
// «нажать» за телефон.
//
// Как работает (Настройки → «📱 Пуш на телефон» → «Подтверждать опасные
// действия на телефоне»):
//   - опасный запрос (phoneApproveWhat: команды агентам кроме безопасных,
//     установка программ и агентов, настройки, доступ рабочих мест, новый
//     телефон, восстановление копии, выключение защиты и т.п.) не
//     выполняется: сервер запоминает его отпечаток (SHA-256 метода, пути и
//     тела), шлёт пуш «🔐 Подтвердите действие» на все телефоны и отвечает
//     401 {approve: id};
//   - панель показывает «Подтвердите на телефоне» и ждёт решения
//     (GET /api/approve/<id>); на телефоне — «Разрешить» / «Запретить»
//     (страница /m/, API /m/api/approvals и /m/api/approve);
//   - после «Разрешить» панель повторяет ТОТ ЖЕ запрос с заголовком
//     X-NM-Approve: id. Разрешение одноразовое и только для запроса с тем же
//     отпечатком: подменить команду или выполнить вторую нельзя;
//   - ожидание — approveTTL, после «Разрешить» повтор — approveUseTTL.
//
// Выключить защиту можно только с разрешения телефона. Потерян телефон —
// закройте Zentrix CSL и удалите в файле данных строку "approve": true
// (раздел "push"), затем подключите новый телефон.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/webpush"
)

const (
	approveTTL    = 3 * time.Minute // ожидание решения на телефоне
	approveUseTTL = 2 * time.Minute // после «Разрешить» — на повтор запроса
	approveMax    = 50              // одновременно ждущих (защита от засорения)
	// approveBodyMax — предел тела опасного запроса, хешируемого для
	// подтверждения: как у readJSON (20 МБ). В PR #318 было 4 МБ — резервная
	// копия, импорт и перенос данных (файл base64 в JSON) больше ~3 МБ
	// получали 413 и не восстанавливались при включённом подтверждении.
	approveBodyMax = clientBodyMax
	// guiSeenQuiet: первые минуты после запуска вход с ранее открытых
	// компьютеров не шлёт пуш (после перезапуска все подключаются заново)
	guiSeenQuiet = 10 * time.Minute
	// guiCookieTTL: вход в панель (cookie nm_token) живёт сутки и
	// продлевается, пока панель открыта; раньше — 5 лет (украденная
	// программой-шпионом cookie годилась годами)
	guiCookieTTL = 24 * time.Hour
)

// appStartedAt — запуск программы (тишина guiSeenQuiet после него).
var appStartedAt = time.Now()

func guiCookie(tok string) *http.Cookie {
	return &http.Cookie{Name: "nm_token", Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: time.Now().Add(guiCookieTTL)}
}

// approval — опасный запрос, ждущий решения на телефоне.
type approval struct {
	ID      string
	What    string // что (заголовок пуша)
	Detail  string // подробности: агент, клиент, команда
	Who     string // кто: администратор этого компьютера или рабочее место
	From    string // адрес
	Hash    string // SHA-256 метода, пути и тела запроса
	Created time.Time
	State   string // pending | ok | deny | used
	Device  string // телефон, принявший решение
	Decided time.Time
}

// approveSafeCommands — команды агентам без последствий: обновить отчёт,
// опросить, просканировать, включить по сети, обновить базы антивируса.
var approveSafeCommands = map[string]bool{
	"refresh": true, "poll-hw": true, "lan-scan": true, "wol": true, "sw-scan": true, "wu-scan": true,
	"av-update": true, "av-scan": true, "flush-dns": true, "reboot-cancel": true, "wpi-list": true, "wu-cancel": true,
}

func jsonFields(body []byte) map[string]interface{} {
	var m map[string]interface{}
	if json.Unmarshal(body, &m) != nil {
		return nil
	}
	return m
}

func jsonStr(m map[string]interface{}, k string) string {
	if s, ok := m[k].(string); ok {
		return s
	}
	return ""
}

// phoneApproveWhatLocked: нужно ли разрешение телефона для запроса и как
// его описать. Под a.mu (имена агентов и клиентов).
func (a *App) phoneApproveWhatLocked(p, m string, body []byte) (what, detail string, need bool) {
	if m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions {
		return "", "", false
	}
	p = strings.Trim(p, "/")
	seg := strings.Split(p, "/")
	f := jsonFields(body)
	clientOf := func(id string) string {
		if c := a.findClient(id); c != nil {
			return "клиент «" + c.Name + "»"
		}
		return ""
	}
	switch {
	case p == "settings":
		return "Изменение настроек Zentrix CSL", "", true
	case p == "import":
		return "Импорт клиентов и узлов", "", true
	case p == "quit":
		return "Выход из Zentrix CSL (мониторинг остановится)", "", true
	case p == "console-users":
		return "Учётные записи локальной консоли агентов", "", true
	case p == "autoinstall":
		return "Автоустановка агентов (логин и пароль учётной записи)", "", true
	case p == "winupdates/install":
		return "Установка обновлений Windows на компьютерах клиентов", "", true
	case p == "update/install":
		return "Обновление Zentrix CSL", "", true
	case p == "agents/update-all":
		return "Обновление всех агентов", "", true
	case strings.HasPrefix(p, "transfer/"):
		if b, _ := f["preview"].(bool); b {
			return "", "", false // только разбор файла
		}
		return "Перенос данных Zentrix CSL (файл с паролями)", p, true
	case p == "security/scripts" || strings.HasPrefix(p, "security/scripts/"):
		return "Исключения контроля скриптов", "", true
	case p == "security/guitoken":
		return "Новый ключ панели", "", true
	case p == "security/totp":
		switch jsonStr(f, "action") {
		case "new", "disable":
			return "Смена или выключение Google Authenticator", "", true
		}
		return "", "", false
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "command":
		act := jsonStr(f, "action")
		if approveSafeCommands[act] {
			return "", "", false
		}
		label := allowedCommands[act]
		if label == "" {
			label = act
		}
		who := "агент " + seg[1]
		if rec := a.agents[seg[1]]; rec != nil {
			who = a.agentTitle(rec)
			if c := clientOf(rec.ClientID); c != "" {
				who += ", " + c
			}
		}
		d := who
		if arg := strings.TrimSpace(jsonStr(f, "arg")); arg != "" {
			d += "\n" + trimRunes(arg, 300)
		}
		if cr, ok := f["cred"].(map[string]interface{}); ok && jsonStr(cr, "user") != "" {
			d += "\nот имени: " + trimRunes(jsonStr(cr, "user"), 80)
		}
		return "Команда агенту: " + label, d, true
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "vm-off":
		return "Выключение виртуальной машины", "", true
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "hw-resetpin":
		return "Сброс сертификата iDRAC / iLO / ESXi", "", true
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "pause":
		return "Пауза мониторинга", clientOf(seg[1]), true
	case len(seg) == 3 && seg[0] == "clients" && seg[2] == "regenkey":
		return "Новый ключ агентов (все агенты клиента переподключаются)", clientOf(seg[1]), true
	case len(seg) == 4 && seg[0] == "clients" && seg[2] == "wpi" && seg[3] == "install":
		return "Установка программ на компьютеры", clientOf(seg[1]), true
	case len(seg) == 2 && seg[0] == "clients" && m == http.MethodDelete:
		return "Удаление клиента", clientOf(seg[1]), true
	case p == "clients" && m == http.MethodPost:
		// только опасные изменения карточки (clientrisk.go); без тела —
		// «может понадобиться», чтобы phoneGate прочитал его
		if body == nil {
			return "Опасные изменения карточки клиента", "", true
		}
		risk := a.clientRiskLocked(body)
		if len(risk) == 0 {
			return "", "", false
		}
		name := strings.TrimSpace(jsonStr(f, "name"))
		return "Опасные изменения карточки клиента", strings.TrimSpace("клиент «" + name + "»\n" + strings.Join(risk, "\n")), true
	case p == "security/netguard/cfg" && m == http.MethodPost:
		// только ослабление контроля сети (netguard.go)
		if body == nil {
			return "Ослабление контроля локальной сети", "", true
		}
		risk := a.netGuardRiskLocked(body)
		if len(risk) == 0 {
			return "", "", false
		}
		return "Ослабление контроля локальной сети", strings.Join(risk, "\n"), true
	case len(seg) == 3 && seg[0] == "router" && seg[2] == "resetkey":
		return "Сброс доверенного SSH-ключа маршрутизатора", "узел " + seg[1], true
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "assign":
		return "Переназначение агента другому клиенту", "агент " + seg[1], true
	case len(seg) == 3 && seg[0] == "hosts" && seg[2] == "agent":
		return "Смена агента, проверяющего узел", "узел " + seg[1], true
	case seg[0] == "security" && len(seg) >= 2 && seg[1] == "filters":
		return "Изменение фильтров событий безопасности", "", true
	case len(seg) == 3 && seg[0] == "agents" && seg[2] == "seclog-days":
		return "Изменение срока хранения журнала безопасности", "агент " + seg[1], true
	case len(seg) == 3 && seg[0] == "lan" && (seg[2] == "install" || seg[2] == "install-batch" || seg[2] == "install-linux"):
		return "Установка агентов на компьютеры сети (логин и пароль)", clientOf(seg[1]), true
	case p == "remote/allow" || p == "remote/users" || strings.HasPrefix(p, "remote/users/"):
		return "Доступ рабочих мест администраторов к серверу", "", true
	case p == "backups/restore":
		if b, _ := f["preview"].(bool); b {
			return "", "", false
		}
		return "Восстановление данных из резервной копии (заменит все настройки)", "", true
	case p == "push":
		return "Изменение пуш-уведомлений", "", true
	case p == "push/pair":
		return "Подключение нового телефона", "", true
	case p == "push/remove":
		return "Отключение телефона", "", true
	case p == "push/approve":
		if on, _ := f["on"].(bool); on {
			return "", "", false
		}
		return "Выключение подтверждения на телефоне", "", true
	}
	return "", "", false
}

func approveHash(m, p, query string, body []byte) string {
	h := sha256.New()
	io.WriteString(h, m+" "+strings.Trim(p, "/")+"?"+query+"\n")
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func (a *App) approvePruneLocked(now time.Time) {
	for id, ap := range a.approvals {
		if now.Sub(ap.Created) > approveTTL+approveUseTTL+time.Minute {
			delete(a.approvals, id)
		}
	}
}

// phoneGate: true — можно выполнять; false — ответ уже отправлен.
func (a *App) phoneGate(w http.ResponseWriter, r *http.Request, p string) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	a.mu.RLock()
	on := a.data.Settings.Push.Approve
	// тело читаем только у запросов, которым может понадобиться разрешение
	_, _, maybe := a.phoneApproveWhatLocked(p, r.Method, nil)
	a.mu.RUnlock()
	if !on || !maybe && strings.Trim(p, "/") != "security/totp" {
		return true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, approveBodyMax+1))
	r.Body.Close()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "не удалось прочитать тело запроса")
		return false
	}
	if len(body) > approveBodyMax {
		writeErr(w, http.StatusRequestEntityTooLarge, "тело запроса слишком большое для подтверждения")
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	what, detail, need := a.phoneApproveWhatLocked(p, r.Method, body)
	if !need {
		return true
	}
	if a.approvals == nil {
		a.approvals = map[string]*approval{}
	}
	a.approvePruneLocked(now)
	hash := approveHash(r.Method, p, r.URL.RawQuery, body)
	if id := r.Header.Get("X-NM-Approve"); id != "" {
		ap := a.approvals[id]
		switch {
		case ap == nil || ap.Hash != hash:
			writeErr(w, 403, "разрешение с телефона не найдено или запрос изменился — повторите действие")
			return false
		case ap.State == "ok" && now.Sub(ap.Decided) <= approveUseTTL:
			ap.State = "used"
			a.logLocked("info", "", "📱 Выполнено с разрешения телефона «"+ap.Device+"»: "+ap.What, trimRunes(ap.Detail, 300))
			return true
		case ap.State == "deny":
			writeErr(w, 403, "действие запрещено на телефоне «"+ap.Device+"»")
			return false
		case ap.State == "pending" && now.Sub(ap.Created) <= approveTTL:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(map[string]interface{}{"error": "Подтвердите действие на телефоне", "approve": ap.ID, "what": ap.What})
			return false
		default:
			writeErr(w, 403, "разрешение с телефона устарело или уже использовано — повторите действие")
			return false
		}
	}
	if len(a.data.Settings.Push.Devices) == 0 {
		writeErr(w, 403, "Включено подтверждение опасных действий на телефоне, но ни один телефон не подключён. Закройте Zentrix CSL и удалите в файле данных строку \"approve\": true (раздел \"push\"), затем подключите телефон.")
		return false
	}
	if len(a.approvals) >= approveMax {
		writeErr(w, 429, "слишком много запросов ждут подтверждения на телефоне — подождите несколько минут")
		return false
	}
	from, _, _ := net.SplitHostPort(r.RemoteAddr)
	ap := &approval{ID: randToken(12), What: what, Detail: detail, Who: whoUser(r), From: from, Hash: hash, Created: now, State: "pending"}
	a.approvals[ap.ID] = ap
	a.logLocked("info", "", "📱 Запрошено разрешение на телефоне: "+what, strings.TrimSpace(trimRunes(detail, 300)+"\nКто: "+ap.Who+approveFrom(from)))
	a.approvePushLocked(ap)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	json.NewEncoder(w).Encode(map[string]interface{}{"error": "Подтвердите действие на телефоне", "approve": ap.ID, "what": what})
	return false
}

// approvePushLocked — пуш «🔐 Подтвердите действие» на все телефоны (без
// фильтра групп событий и тихих часов).
func (a *App) approvePushLocked(ap *approval) {
	body := ap.What
	if ap.Detail != "" {
		body += "\n" + ap.Detail
	}
	body += "\nКто: " + ap.Who + approveFrom(ap.From)
	a.securityPushLocked("🔐 Подтвердите действие", trimRunes(body, 600), "approve-"+ap.ID, "/m/#approve="+ap.ID, approveTTL)
}

// approveFrom — откуда пришёл опасный запрос (панель, не телефон): с самого
// сервера (127.0.0.1 — панель открыта на нём, в том числе через Radmin /
// RDP) или с другого адреса (рабочее место, VPN). Телефон отвечает отдельно,
// своим адресом. 1.0.276: без пояснения адрес 127.0.0.1 в журнале
// принимали за адрес телефона.
func approveFrom(ip string) string {
	if x := net.ParseIP(ip); x != nil && x.IsLoopback() {
		return " (панель на самом сервере)"
	}
	if ip == "" {
		return ""
	}
	return " (панель с адреса " + ip + ")"
}

// securityPushLocked — служебный пуш на все подключённые телефоны.
func (a *App) securityPushLocked(title, body, tag, link string, ttl time.Duration) {
	p := a.data.Settings.Push
	if !p.Enabled || len(p.Devices) == 0 {
		return
	}
	key, err := a.pushKeyLocked()
	if err != nil {
		return
	}
	b, _ := json.Marshal(map[string]interface{}{"title": title, "body": body, "tag": tag, "id": "", "sev": "critical", "url": link})
	targets := a.pushTargetsLocked("")
	go a.pushDeliver(key, targets, webpush.Message{Payload: b, Urgency: "high", TTL: ttl})
}

// securityNoticeLocked — событие безопасности: журнал, пуш и Telegram.
func (a *App) securityNoticeLocked(title, body string) {
	a.logLocked("warning", "", "🔐 "+title, body)
	a.securityPushLocked("🔐 "+title, trimRunes(body, 600), "sec-"+newID(), "/m/", 24*time.Hour)
	if a.data.Settings.TelegramEnabled {
		go a.sendTelegram("🔐 <b>"+html.EscapeString(title)+"</b>\n"+html.EscapeString(body), nil, false)
	}
}

// approvalsPending — ждущие решения запросы для страницы телефона.
func (a *App) approvalsPending() map[string]interface{} {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.approvePruneLocked(now)
	type item struct {
		ID      string    `json:"id"`
		What    string    `json:"what"`
		Detail  string    `json:"detail,omitempty"`
		Who     string    `json:"who"`
		From    string    `json:"from,omitempty"`
		Created time.Time `json:"created"`
		Until   time.Time `json:"until"`
	}
	out := []item{}
	for _, ap := range a.approvals {
		if ap.State == "pending" && now.Sub(ap.Created) <= approveTTL {
			out = append(out, item{ap.ID, ap.What, ap.Detail, ap.Who, ap.From, ap.Created, ap.Created.Add(approveTTL)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return map[string]interface{}{"approvals": out, "time": now}
}

// phoneDecide — «Разрешить» / «Запретить» с телефона (по его токену).
func (a *App) phoneDecide(w http.ResponseWriter, r *http.Request, device string) {
	var q struct {
		ID string `json:"id"`
		OK bool   `json:"ok"`
	}
	if err := readJSON(r, &q); err != nil || q.ID == "" {
		writeErr(w, 400, "не указан запрос")
		return
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	ap := a.approvals[q.ID]
	if ap == nil || ap.State != "pending" || now.Sub(ap.Created) > approveTTL {
		writeErr(w, 404, "запрос уже решён или устарел")
		return
	}
	ap.Device, ap.Decided = device, now
	if q.OK {
		ap.State = "ok"
		phoneIP, _, _ := net.SplitHostPort(r.RemoteAddr)
		a.logLocked("info", "", "📱 Разрешено на телефоне «"+device+"»: "+ap.What, strings.TrimSpace(trimRunes(ap.Detail, 300)+"\nКто: "+ap.Who+approveFrom(ap.From)+"\nАдрес телефона: "+phoneIP))
	} else {
		ap.State = "deny"
		a.securityNoticeLocked("Запрещено на телефоне: "+ap.What,
			fmt.Sprintf("Телефон «%s» запретил действие. %s\nКто: %s, адрес %s. Если это были не вы — смените пароли и проверьте главный компьютер на вирусы.", device, ap.Detail, ap.Who, ap.From))
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// apiApproveState — GET /api/approve/<id> для окна ожидания в панели.
func (a *App) apiApproveState(w http.ResponseWriter, id string) {
	now := time.Now()
	a.mu.RLock()
	defer a.mu.RUnlock()
	ap := a.approvals[id]
	if ap == nil {
		writeJSON(w, map[string]string{"state": "expired"})
		return
	}
	st := ap.State
	if st == "pending" && now.Sub(ap.Created) > approveTTL || st == "ok" && now.Sub(ap.Decided) > approveUseTTL {
		st = "expired"
	}
	writeJSON(w, map[string]interface{}{"state": st, "what": ap.What, "device": ap.Device, "until": ap.Created.Add(approveTTL)})
}

// apiPushApprove — POST /api/push/approve {on}: включить (нужен работающий
// порт телефона и хотя бы один телефон) или выключить (только с разрешения
// телефона — phoneGate).
func (a *App) apiPushApprove(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "недостаточно прав")
		return
	}
	var q struct {
		On bool `json:"on"`
	}
	if err := readJSON(r, &q); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	st := &a.data.Settings.Push
	if q.On {
		if !st.Enabled || a.push.srv == nil {
			a.mu.Unlock()
			writeErr(w, 400, "сначала включите пуш-уведомления и сохраните — порт телефона должен работать")
			return
		}
		if len(st.Devices) == 0 {
			a.mu.Unlock()
			writeErr(w, 400, "сначала подключите телефон и проверьте, что пуш приходит")
			return
		}
	}
	if st.Approve != q.On {
		st.Approve = q.On
		if q.On {
			a.securityNoticeLocked("Включено подтверждение опасных действий на телефоне",
				"Команды агентам, установка программ и агентов, изменение настроек и доступа теперь выполняются только после «Разрешить» на подключённом телефоне. Кто: "+whoUser(r)+".")
		} else {
			a.securityNoticeLocked("Выключено подтверждение опасных действий на телефоне", "Кто: "+whoUser(r)+".")
		}
	}
	a.mu.Unlock()
	a.requestSave()
	writeJSON(w, a.pushInfo())
}

// apiGUIToken — POST /api/security/guitoken: новый ключ панели. Только на
// самом сервере (рабочие места ключа панели не знают). Старые ссылки с
// ключом, входы браузеров и ссылка расширения ИИ перестают действовать.
func (a *App) apiGUIToken(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-NM-Role") != "" {
		writeErr(w, 403, "ключ панели меняется только на самом сервере")
		return
	}
	tok := newKey()
	a.mu.Lock()
	old := a.data.Settings.GUIToken
	a.data.Settings.GUIToken = tok
	if old != "" {
		a.guiURL = strings.Replace(a.guiURL, "t="+old, "t="+tok, 1)
	}
	a.securityNoticeLocked("Ключ панели заменён",
		"Старые ссылки на панель с ключом, сохранённые входы браузеров и ссылка расширения Zentrix CSL ИИ больше не действуют. Кто: "+whoUser(r)+".")
	a.mu.Unlock()
	a.requestSave()
	http.SetCookie(w, guiCookie(tok))
	writeJSON(w, map[string]bool{"ok": true})
}

// guiLoginNotice — панель открыта по ссылке с токеном с другого компьютера
// (не с этого): журнал и пуш, если адрес новый в этом запуске программы.
func (a *App) guiLoginNotice(r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return
	}
	if x := net.ParseIP(ip); x == nil || x.IsLoopback() {
		return
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.guiSeen == nil {
		a.guiSeen = map[string]time.Time{}
	}
	_, seen := a.guiSeen[ip]
	a.guiSeen[ip] = now
	if seen {
		return
	}
	ua := trimRunes(r.UserAgent(), 120)
	if now.Sub(appStartedAt) < guiSeenQuiet {
		a.logLocked("info", "", "Панель открыта с другого компьютера", "Адрес "+ip+", "+ua)
		return
	}
	a.securityNoticeLocked("Панель открыта с другого компьютера",
		"Адрес "+ip+" ("+ua+") — по ссылке с ключом панели. Если это не вы — ключ панели украден: смените его (Настройки → Безопасность) и проверьте компьютеры на вирусы.")
}
