package admin

// Контроль локальной сети (1.0.309) — раздел «Безопасность → Контроль сети».
//
// Включается для выбранных организаций (Client.NetGuard). Что делается:
//   - агенты Windows организации (полная версия) читают журнал Security —
//     подключения к выбранным общим папкам и отказы в доступе к ним,
//     неудачные сетевые входы и Kerberos, блокировки учётных записей, очистку
//     журнала — и присылают события с отчётами (report.NetGuardReport);
//   - Zentrix CSL добавляет события сети: новое устройство (сканирование
//     сети, lan.go), адрес перешёл к другому устройству (другой MAC), новая
//     или удалённая общая папка; ставит важность и поднимает тревоги;
//   - журнал хранится на главном агенте организации (90–365 дней): Zentrix
//     CSL передаёт ему пачки событий (Reply.NetGuardStore) и повторяет пачку,
//     пока агент не подтвердит запись. Пока главный агент недоступен,
//     события ждут в netguard.json (не больше ngPendingMax — дальше
//     вытесняются старые, потеря видна в разделе);
//   - интерактивный отчёт для расследования строится по запросу: условия
//     уходят главному агенту (Reply.NetGuardQuery), он отбирает события за
//     период со сводками и присылает их (Report.NetGuardData);
//   - «Опросить общие папки» (Reply.NetGuardScan): агент перечисляет свои
//     общие папки и папки компьютеров сети с открытым портом 445 (по
//     последнему сканированию), администратор выбирает, что контролировать.
//     Контроль доступа к папке ведёт агент на компьютере с папкой — у папок
//     компьютеров без агента выбор недоступен (подсказка «установите агента»).
//
// Ослабление контроля (выключение, меньший срок, снятие папок, отказ от
// включения аудита агентами) — под код Google Authenticator и разрешение
// телефона (totp.go, phoneapprove.go), как опасные изменения карточки.

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

const (
	ngPendingMax    = 50000            // событий в очереди на запись у главного агента
	ngBatchMax      = 3000             // событий в одной пачке главному агенту
	ngResend        = 90 * time.Second // повтор пачки / запроса без ответа
	ngQueryExpire   = 15 * time.Minute
	ngRecentMax     = 300 // последних событий в разделе
	ngDaysKeep      = 400 // дней счётчиков (сводка раздела и презентация)
	ngStoreOnline   = 15 * time.Minute
	ngSeenTTL       = 3 * time.Hour
	ngBruteN        = 10 // неудачных входов за час с одного адреса — подбор пароля
	ngDenyN         = 3  // отказов в доступе за час — тревога
	ngQueryItemsMax = 5000
	ngSharesMax     = 200 // общих папок под контролем на одном компьютере
)

// NetGuardSet — настройка контроля сети организации (Client.NetGuard).
type NetGuardSet struct {
	On bool `json:"on"`
	// Keep: дней хранения журнала на главном агенте (90–365).
	Keep int `json:"keep"`
	// Audit: агенты сами включают нужный аудит Windows (auditpol). false —
	// аудит задаёт групповая политика домена.
	Audit bool `json:"audit"`
	// Store: ID главного агента, хранящего журнал ("" — выбирается сам).
	Store string `json:"store,omitempty"`
	// Shares: ID агента → имена общих папок его компьютера под контролем.
	Shares map[string][]string `json:"shares,omitempty"`
	Since  time.Time           `json:"since,omitempty"`
}

func (s *NetGuardSet) keep() int {
	if s == nil || s.Keep <= 0 {
		return report.NetGuardKeepMin
	}
	if s.Keep < report.NetGuardKeepMin {
		return report.NetGuardKeepMin
	}
	if s.Keep > report.NetGuardKeepMax {
		return report.NetGuardKeepMax
	}
	return s.Keep
}

func (s *NetGuardSet) on() bool { return s != nil && s.On }

// ngAgent — последнее состояние агента по контролю сети.
type ngAgent struct {
	Host     string                 `json:"host"`
	Shares   []report.NetGuardShare `json:"shares,omitempty"`
	SharesAt time.Time              `json:"sharesAt,omitempty"`
	Audit    map[string]string      `json:"audit,omitempty"`
	ReadAt   time.Time              `json:"readAt,omitempty"`
	Err      string                 `json:"err,omitempty"`
	Dropped  int                    `json:"dropped,omitempty"`
	At       time.Time              `json:"at"`
}

// ngState — контроль сети одной организации (netguard.json).
type ngState struct {
	Pending    []report.NetGuardEvent     `json:"pending,omitempty"`
	Batch      *report.NetGuardStoreReq   `json:"batch,omitempty"`
	BatchTo    string                     `json:"batchTo,omitempty"`
	Lost       int                        `json:"lost,omitempty"`
	Stored     int64                      `json:"stored,omitempty"`
	Store      *report.NetGuardStoreState `json:"store,omitempty"`
	StoreAgent string                     `json:"storeAgent,omitempty"`
	Agents     map[string]*ngAgent        `json:"agents,omitempty"`
	Recent     []report.NetGuardEvent     `json:"recent,omitempty"`
	Days       map[string]map[string]int  `json:"days,omitempty"`
	Scan       *report.NetGuardScan       `json:"scan,omitempty"`
	ScanAt     time.Time                  `json:"scanAt,omitempty"`
	ScanAgent  string                     `json:"scanAgent,omitempty"`
	Data       *report.NetGuardData       `json:"data,omitempty"` // последний отчёт (для страницы отчёта)
	DataAt     time.Time                  `json:"dataAt,omitempty"`

	batchSent                 time.Time
	scanReq                   *report.NetGuardScanReq
	scanReqAt, scanSent       time.Time
	scanErr                   string
	q                         *report.NetGuardQuery
	qAt, qSent                time.Time
	qErr                      string
	seen                      map[string]time.Time
	storeWarned, lostWarnedAt time.Time
	lostWarnedN               int
}

func (a *App) ngLocked(cid string) *ngState {
	if a.ng == nil {
		a.ng = map[string]*ngState{}
	}
	st := a.ng[cid]
	if st == nil {
		st = &ngState{}
		a.ng[cid] = st
	}
	if st.Agents == nil {
		st.Agents = map[string]*ngAgent{}
	}
	if st.Days == nil {
		st.Days = map[string]map[string]int{}
	}
	return st
}

func (a *App) loadNetGuard() {
	b, err := os.ReadFile(filepath.Join(a.dir, "netguard.json"))
	if err != nil {
		return
	}
	m := map[string]*ngState{}
	if json.Unmarshal(b, &m) == nil {
		a.ng = m
	}
}

// saveNetGuard пишет netguard.json, если что-то изменилось (из saveAgents).
func (a *App) saveNetGuard() {
	a.mu.Lock()
	if !a.ngDirty {
		a.mu.Unlock()
		return
	}
	a.ngDirty = false
	b, err := json.Marshal(a.ng)
	a.mu.Unlock()
	if err == nil {
		if err := writeFileAtomic(filepath.Join(a.dir, "netguard.json"), b); err != nil {
			a.mu.Lock()
			a.ngDirty = true
			a.mu.Unlock()
		}
	}
}

// ---------------------------------------------------------------- отчёт агента

// netGuardReportLocked принимает данные контроля сети из отчёта агента.
// Всё, кроме флагов возможностей, из сохранённого отчёта убирается.
func (a *App) netGuardReportLocked(c *Client, rec *AgentRec, r *report.Report, now time.Time) {
	ng, stState, data, scan := r.NetGuard, r.NetGuardStore, r.NetGuardData, r.NetGuardScan
	r.NetGuard, r.NetGuardStore, r.NetGuardData, r.NetGuardScan = nil, nil, nil, nil
	if c == nil || (ng == nil && stState == nil && data == nil && scan == nil) {
		return
	}
	if _, ok := a.ng[c.ID]; !ok && !c.NetGuard.on() {
		return // контроль не включался: не заводить состояние
	}
	st := a.ngLocked(c.ID)
	set := c.NetGuard
	if ng != nil {
		ag := st.Agents[rec.ID]
		if ag == nil {
			ag = &ngAgent{}
			st.Agents[rec.ID] = ag
		}
		prev := ag.Shares
		hadShares := !ag.SharesAt.IsZero()
		ag.Host, ag.At, ag.Err, ag.Dropped = rec.Hostname, now, trimRunes(ng.Err, 500), ng.Dropped
		if ng.Audit != nil {
			ag.Audit = ng.Audit
		}
		if !ng.ReadAt.IsZero() {
			ag.ReadAt = ng.ReadAt
		}
		if !ng.SharesAt.IsZero() && ng.SharesAt != ag.SharesAt {
			ag.Shares, ag.SharesAt = cleanNGShares(ng.Shares), ng.SharesAt
			if hadShares && set.on() {
				a.ngShareDiffLocked(c, rec, st, prev, ag.Shares, now)
			}
		}
		if set.on() && len(ng.Events) > 0 {
			a.ngAddLocked(c, rec, st, ng.Events, now)
		}
		a.ngDirty = true
	}
	if stState != nil && (rec.ID == st.BatchTo || rec.ID == st.StoreAgent || st.StoreAgent == "") {
		st.Store, st.StoreAgent = stState, rec.ID
		if st.Batch != nil && stState.Ack == st.Batch.ID && st.BatchTo == rec.ID {
			st.Stored += int64(len(st.Batch.Items))
			st.Batch, st.BatchTo, st.batchSent = nil, "", time.Time{}
		}
		a.ngDirty = true
	}
	if data != nil && st.q != nil && data.ID == st.q.ID {
		if len(data.Items) > ngQueryItemsMax {
			data.Items, data.Truncated = data.Items[:ngQueryItemsMax], true
		}
		st.Data, st.DataAt, st.q, st.qErr = data, now, nil, ""
		if data.Store != nil {
			st.Store = data.Store
		}
		a.ngDirty = true
	}
	if scan != nil && st.scanReq != nil && scan.ID == st.scanReq.ID {
		for i := range scan.Shares {
			scan.Shares[i] = cleanNGShare(scan.Shares[i])
		}
		if len(scan.Shares) > 2000 {
			scan.Shares = scan.Shares[:2000]
		}
		if len(scan.Errors) > 300 {
			scan.Errors = scan.Errors[:300]
		}
		st.Scan, st.ScanAt, st.ScanAgent, st.scanReq, st.scanErr = scan, now, rec.ID, nil, ""
		a.ngDirty = true
	}
}

func cleanNGShare(s report.NetGuardShare) report.NetGuardShare {
	s.Host, s.IP, s.Name = trimRunes(s.Host, 100), trimRunes(s.IP, 60), trimRunes(s.Name, 120)
	s.Path, s.Remark = trimRunes(s.Path, 300), trimRunes(s.Remark, 200)
	return s
}

func cleanNGShares(in []report.NetGuardShare) []report.NetGuardShare {
	if len(in) > 500 {
		in = in[:500]
	}
	out := make([]report.NetGuardShare, 0, len(in))
	for _, s := range in {
		if s.Name != "" {
			out = append(out, cleanNGShare(s))
		}
	}
	return out
}

func ngClean(e *report.NetGuardEvent) {
	e.ID = trimRunes(e.ID, 40)
	e.Kind = trimRunes(e.Kind, 20)
	e.User, e.IP, e.WS = trimRunes(e.User, 200), trimRunes(e.IP, 60), trimRunes(e.WS, 100)
	e.Share, e.Path, e.MAC, e.Text = trimRunes(e.Share, 200), trimRunes(e.Path, 400), trimRunes(e.MAC, 40), trimRunes(e.Text, 500)
	if e.Count < 0 {
		e.Count = 0
	}
}

func ngKnownKind(k string) bool {
	switch k {
	case report.NGShareAccess, report.NGShareDeny, report.NGLogonFail, report.NGLockout, report.NGLogCleared,
		report.NGDeviceNew, report.NGDeviceMAC, report.NGShareNew, report.NGShareGone:
		return true
	}
	return false
}

// ngAddLocked: события от агента или самого Zentrix CSL — важность,
// тревоги, счётчики, очередь на запись у главного агента.
func (a *App) ngAddLocked(c *Client, rec *AgentRec, st *ngState, evs []report.NetGuardEvent, now time.Time) {
	if st.seen == nil {
		st.seen = map[string]time.Time{}
	}
	for id, t := range st.seen {
		if now.Sub(t) > ngSeenTTL {
			delete(st.seen, id)
		}
	}
	for _, e := range evs {
		ngClean(&e)
		if e.ID == "" || !ngKnownKind(e.Kind) || e.T.IsZero() {
			continue
		}
		if _, dup := st.seen[e.ID]; dup {
			continue // повторная отправка: ответ агенту потерялся
		}
		st.seen[e.ID] = now
		if e.T.After(now.Add(time.Hour)) {
			e.T = now // часы компьютера убежали вперёд
		}
		if rec != nil {
			if e.Host == "" {
				e.Host = rec.Hostname
			}
			e.Agent = rec.ID
		}
		a.ngClassifyLocked(c, rec, &e)
		st.Pending = append(st.Pending, e)
		st.Recent = append(st.Recent, e)
		day := e.T.Local().Format("2006-01-02")
		if st.Days[day] == nil {
			st.Days[day] = map[string]int{}
		}
		st.Days[day][e.Kind] += e.N()
	}
	if over := len(st.Pending) - ngPendingMax; over > 0 {
		st.Lost += over
		st.Pending = append([]report.NetGuardEvent(nil), st.Pending[over:]...)
		if st.Lost-st.lostWarnedN >= 1000 || now.Sub(st.lostWarnedAt) > 24*time.Hour {
			st.lostWarnedN, st.lostWarnedAt = st.Lost, now
			a.logLocked("warning", c.ID, c.Name+": контроль сети — журнал не успевает записываться на главный агент",
				fmt.Sprintf("Главный агент давно не принимает события, в очереди Zentrix CSL %d — старые вытесняются (потеряно %d). Проверьте связь с главным агентом.", len(st.Pending), st.Lost))
		}
	}
	if len(st.Recent) > ngRecentMax {
		st.Recent = append([]report.NetGuardEvent(nil), st.Recent[len(st.Recent)-ngRecentMax:]...)
	}
	if len(st.Days) > ngDaysKeep {
		limit := now.AddDate(0, 0, -ngDaysKeep).Format("2006-01-02")
		for d := range st.Days {
			if d < limit {
				delete(st.Days, d)
			}
		}
	}
	a.ngDirty = true
}

// ngClassifyLocked ставит важность и поднимает тревоги.
func (a *App) ngClassifyLocked(c *Client, rec *AgentRec, e *report.NetGuardEvent) {
	s := a.data.Settings
	agentID := ""
	if rec != nil {
		agentID = rec.ID
	}
	where := e.Host
	if where == "" {
		where = "сеть"
	}
	from := e.IP
	if e.WS != "" {
		if from != "" {
			from += " (" + e.WS + ")"
		} else {
			from = e.WS
		}
	}
	facts := func(extra ...string) string {
		var p []string
		p = append(p, "Когда: "+e.T.Local().Format("02.01.2006 15:04"))
		if !e.Last.IsZero() {
			p[0] += " — " + e.Last.Local().Format("15:04")
		}
		if e.N() > 1 {
			p = append(p, fmt.Sprintf("Повторов за час: %d", e.N()))
		}
		if e.User != "" {
			p = append(p, "Учётная запись: "+e.User)
		}
		if from != "" {
			p = append(p, "Откуда: "+from)
		}
		if e.Share != "" {
			p = append(p, `Папка: \\`+where+`\`+e.Share)
		}
		if e.Path != "" {
			p = append(p, "Файл: "+e.Path)
		}
		if e.MAC != "" {
			p = append(p, "MAC: "+e.MAC)
		}
		if e.Text != "" {
			p = append(p, "Подробности: "+e.Text)
		}
		p = append(p, extra...)
		return strings.TrimSuffix(strings.Join(p, ". "), ".") + "."
	}
	raise := func(sev, key, title, msg string) {
		a.raiseLocked(alertSpec{Key: "ng:" + c.ID + ":" + key, ClientID: c.ID, AgentID: agentID, Severity: sev,
			Title: c.Name + ": " + title, Message: msg, OneShot: true})
	}
	ignored := e.IP != "" && matchIgnored(e.IP, s.SecIgnoreIPs)
	switch e.Kind {
	case report.NGLogCleared:
		e.Sev = "critical"
		raise("critical", "logclear:"+where+":"+e.T.UTC().Format("2006010215"), "очищен журнал безопасности на "+where,
			facts("Так заметают следы после взлома: выясните, кто и зачем очистил журнал. События до очистки — в журнале контроля сети на главном агенте."))
	case report.NGLockout:
		e.Sev = "warning"
		raise("warning", "lockout:"+strings.ToLower(e.User)+":"+e.T.UTC().Format("2006010215"), "заблокирована учётная запись "+e.User,
			facts("Блокировка — следствие серии неверных паролей: подбор пароля или старый пароль, сохранённый на каком-то компьютере (диск, почта, служба). Отчёт «Контроль сети» → поиск по учётной записи покажет, откуда шли попытки."))
	case report.NGLogonFail:
		e.Sev = "info"
		if e.N() >= ngBruteN && !ignored {
			e.Sev = "warning"
			raise("warning", "brute:"+where+":"+e.IP+":"+e.T.UTC().Format("2006010215"), fmt.Sprintf("подбор пароля к %s с %s", where, orDash(from)),
				facts("Множество неудачных входов за час с одного адреса — подбор пароля изнутри сети (заражённый компьютер или злоумышленник). Цепочка: подбор → вход под учётной записью → доступ к данным и шифрование."))
		}
	case report.NGShareDeny:
		e.Sev = "warning"
		if e.N() >= ngDenyN && !ignored {
			raise("warning", "deny:"+where+":"+strings.ToLower(e.Share)+":"+strings.ToLower(e.User)+":"+e.T.UTC().Format("2006010215"),
				fmt.Sprintf("попытки доступа без прав к папке %s на %s", e.Share, where),
				facts("Повторные отказы — попытка получить данные без прав (любопытство сотрудника, чужая учётная запись или вредоносная программа, перебирающая папки)."))
		}
	case report.NGShareAccess:
		e.Sev = "info"
	case report.NGDeviceNew:
		e.Sev = "warning"
		if isRandomMAC(e.MAC) {
			e.Sev = "info"
		}
	case report.NGDeviceMAC:
		e.Sev = "info"
		if a.ngMonitoredIPLocked(c, e.IP) {
			e.Sev = "warning"
			raise("warning", "mac:"+e.IP+":"+strings.ToUpper(e.MAC), "адрес сервера "+e.IP+" теперь у другого устройства",
				facts("Адрес узла под мониторингом отвечает с другим MAC: заменили сетевую карту или сервер — или чужое устройство перехватывает трафик (подмена ARP)."))
		}
	case report.NGShareNew:
		e.Sev = "info"
	case report.NGShareGone:
		e.Sev = "info"
		if c.NetGuard != nil && rec != nil && ngHas(c.NetGuard.Shares[rec.ID], e.Share) {
			e.Sev = "warning"
			raise("warning", "sharegone:"+rec.ID+":"+strings.ToLower(e.Share), "удалена контролируемая общая папка "+e.Share+" на "+where,
				facts("Папка была под контролем доступа. Проверьте, кто и зачем её удалил; пока её нет — контроль доступа к ней не ведётся."))
		}
	}
}

func (a *App) ngMonitoredIPLocked(c *Client, ip string) bool {
	if ip == "" {
		return false
	}
	for _, h := range c.Hosts {
		if h != nil && strings.TrimSpace(h.Address) == ip {
			return true
		}
	}
	return false
}

func ngHas(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// ngShareDiffLocked: появились и исчезли общие папки компьютера.
func (a *App) ngShareDiffLocked(c *Client, rec *AgentRec, st *ngState, prev, cur []report.NetGuardShare, now time.Time) {
	had, has := map[string]report.NetGuardShare{}, map[string]report.NetGuardShare{}
	for _, s := range prev {
		had[strings.ToLower(s.Name)] = s
	}
	for _, s := range cur {
		has[strings.ToLower(s.Name)] = s
	}
	var evs []report.NetGuardEvent
	for k, s := range has {
		if _, ok := had[k]; !ok {
			evs = append(evs, report.NetGuardEvent{ID: newID(), T: now, Kind: report.NGShareNew, Share: s.Name, Path: s.Path, Text: ngShareText(s)})
		}
	}
	for k, s := range had {
		if _, ok := has[k]; !ok {
			evs = append(evs, report.NetGuardEvent{ID: newID(), T: now, Kind: report.NGShareGone, Share: s.Name, Path: s.Path, Text: ngShareText(s)})
		}
	}
	if len(evs) > 0 {
		sort.Slice(evs, func(i, j int) bool { return evs[i].Share < evs[j].Share })
		a.ngAddLocked(c, rec, st, evs, now)
	}
}

func ngShareText(s report.NetGuardShare) string {
	if s.Remark != "" {
		return "описание: " + s.Remark
	}
	return ""
}

// netGuardLanLocked: события сканирования сети (из mergeLanLocked) —
// новые устройства и адреса, перешедшие к другому MAC.
func (a *App) netGuardLanLocked(c *Client, rec *AgentRec, fresh []*LanDevice, moved []ngMoved, now time.Time) {
	if !c.NetGuard.on() || len(fresh)+len(moved) == 0 {
		return
	}
	st := a.ngLocked(c.ID)
	var evs []report.NetGuardEvent
	for _, d := range fresh {
		text := d.Vendor
		if d.Name != "" {
			text = strings.TrimSpace(d.Name + ", " + text)
		}
		text = strings.Trim(text, ", ")
		if isRandomMAC(d.MAC) {
			text = strings.TrimPrefix(text+"; случайный MAC (телефон или ноутбук в Wi-Fi)", "; ")
		}
		evs = append(evs, report.NetGuardEvent{ID: newID(), T: now, Kind: report.NGDeviceNew, IP: d.IP, MAC: d.MAC, WS: d.Name, Text: text})
	}
	for _, m := range moved {
		evs = append(evs, report.NetGuardEvent{ID: newID(), T: now, Kind: report.NGDeviceMAC, IP: m.IP, MAC: m.MAC,
			Text: "прежний MAC " + m.Old + "; " + strings.Trim(m.Vendor, " ")})
	}
	a.ngAddLocked(c, rec, st, evs, now)
	// Новое устройство: тревога — как у «новые устройства у всех клиентов»,
	// но для организаций с контролем сети всегда (кроме случайных MAC).
	for _, d := range fresh {
		if isRandomMAC(d.MAC) || c.LanAlerts || a.data.Settings.SecLanAll && !c.SecOff {
			continue // тревогу уже подняла mergeLanLocked (тот же ключ)
		}
		title := fmt.Sprintf("%s: новое устройство в сети — %s", c.Name, devTitle(d))
		detail := "Найдено агентом " + rec.Hostname + ". MAC: " + orDash(d.MAC) + ", производитель: " + orDash(d.Vendor) +
			". Включён контроль локальной сети: неизвестное устройство может быть несанкционированным подключением. Если устройство знакомо — отметьте его «Известное» на вкладке «Устройства» клиента."
		a.raiseLocked(alertSpec{Key: "lan:" + c.ID + ":" + d.Key, ClientID: c.ID, Severity: "warning", Title: title, Message: detail})
	}
}

// ngMoved — адрес IP, ответивший с другим MAC.
type ngMoved struct{ IP, MAC, Old, Vendor string }

// ---------------------------------------------------------------- ответ агенту

// ngStoreAgentLocked: главный агент организации, хранящий журнал.
func (a *App) ngStoreAgentLocked(c *Client, now time.Time) *AgentRec {
	set := c.NetGuard
	var best *AgentRec
	for _, r := range a.clientAgentsLocked(c.ID) { // сначала недавние
		if r.RelayPort <= 0 || r.Report == nil {
			continue
		}
		if set != nil && set.Store == r.ID {
			return r
		}
		if best == nil || now.Sub(best.LastSeen) > ngStoreOnline && now.Sub(r.LastSeen) <= ngStoreOnline {
			best = r
		}
	}
	if set != nil && set.Store != "" {
		if r := a.agents[set.Store]; r != nil && r.ClientID == c.ID && r.Report != nil {
			return r // выбран вручную (главный агент мог быть выключен на время)
		}
	}
	return best
}

// ngScanAgentLocked: агент, опрашивающий общие папки сети — главный агент
// полной версии или любой другой агент Windows полной версии на связи.
func (a *App) ngScanAgentLocked(c *Client, now time.Time) *AgentRec {
	if r := a.ngStoreAgentLocked(c, now); r != nil && r.Report != nil && r.Report.NetGuardCollect && now.Sub(r.LastSeen) <= ngStoreOnline {
		return r
	}
	for _, r := range a.clientAgentsLocked(c.ID) {
		if r.Report != nil && r.Report.NetGuardCollect && now.Sub(r.LastSeen) <= ngStoreOnline && !agentIsPC(r) {
			return r
		}
	}
	for _, r := range a.clientAgentsLocked(c.ID) {
		if r.Report != nil && r.Report.NetGuardCollect && now.Sub(r.LastSeen) <= ngStoreOnline {
			return r
		}
	}
	return nil
}

// netGuardReplyLocked: настройка, пачка для журнала, запросы.
func (a *App) netGuardReplyLocked(c *Client, rec *AgentRec, reply *report.Reply, now time.Time) {
	reply.NetGuardSet = true
	if c == nil || !c.NetGuard.on() {
		return
	}
	set := c.NetGuard
	reply.NetGuard = &report.NetGuardCfg{On: true, Shares: append([]string(nil), set.Shares[rec.ID]...), Audit: set.Audit}
	st := a.ngLocked(c.ID)
	store := a.ngStoreAgentLocked(c, now)
	if store == rec && rec.Report != nil && rec.Report.NetGuardOK {
		if st.Batch != nil && st.BatchTo != rec.ID {
			st.BatchTo, st.batchSent = rec.ID, time.Time{} // главный агент сменился
		}
		if st.Batch == nil && len(st.Pending) > 0 {
			n := len(st.Pending)
			if n > ngBatchMax {
				n = ngBatchMax
			}
			st.Batch = &report.NetGuardStoreReq{ID: newID(), Keep: set.keep(), Items: append([]report.NetGuardEvent(nil), st.Pending[:n]...)}
			st.Pending = append([]report.NetGuardEvent(nil), st.Pending[n:]...)
			st.BatchTo, st.batchSent = rec.ID, time.Time{}
			a.ngDirty = true
		}
		if st.Batch == nil && (st.Store == nil || st.StoreAgent != rec.ID || st.Store.Keep != set.keep()) {
			// пустая пачка: журнал заводится на агенте, он узнаёт срок хранения
			st.Batch = &report.NetGuardStoreReq{ID: newID(), Keep: set.keep()}
			st.BatchTo, st.batchSent = rec.ID, time.Time{}
			a.ngDirty = true
		}
		if st.Batch != nil && (st.batchSent.IsZero() || now.Sub(st.batchSent) >= ngResend) {
			st.Batch.Keep = set.keep()
			reply.NetGuardStore, st.batchSent = st.Batch, now
		}
		if st.q != nil {
			if now.Sub(st.qAt) > ngQueryExpire {
				st.q, st.qErr = nil, "главный агент не прислал отчёт за "+humanDuration(ngQueryExpire)+" — проверьте, что он на связи"
			} else if st.qSent.IsZero() || now.Sub(st.qSent) >= ngResend {
				c := *st.q
				reply.NetGuardQuery, st.qSent = &c, now
			}
		}
	}
	if st.scanReq != nil && st.ScanAgent == rec.ID {
		if now.Sub(st.scanReqAt) > ngQueryExpire {
			st.scanReq, st.scanErr = nil, "агент не прислал список общих папок за "+humanDuration(ngQueryExpire)
		} else if st.scanSent.IsZero() || now.Sub(st.scanSent) >= ngResend {
			c := *st.scanReq
			reply.NetGuardScan, st.scanSent = &c, now
		}
	}
}

// ---------------------------------------------------------------- API

type ngAgentView struct {
	ID       string                 `json:"id"`
	Host     string                 `json:"host"`
	Online   bool                   `json:"online"`
	Collect  bool                   `json:"collect"` // читает журнал (Windows, полная версия 1.0.309+)
	Light    bool                   `json:"light"`
	Main     bool                   `json:"main"`
	PC       bool                   `json:"pc"`
	IPs      []string               `json:"ips,omitempty"`
	Version  string                 `json:"version,omitempty"`
	Shares   []report.NetGuardShare `json:"shares"`
	SharesAt time.Time              `json:"sharesAt,omitempty"`
	Watched  []string               `json:"watched"`
	Audit    map[string]string      `json:"audit,omitempty"`
	AuditOK  *bool                  `json:"auditOk,omitempty"`
	ReadAt   time.Time              `json:"readAt,omitempty"`
	Err      string                 `json:"err,omitempty"`
	Dropped  int                    `json:"dropped,omitempty"`
}

type ngClientView struct {
	ID         string                     `json:"id"`
	Name       string                     `json:"name"`
	On         bool                       `json:"on"`
	Keep       int                        `json:"keep"`
	Audit      bool                       `json:"audit"`
	Since      time.Time                  `json:"since,omitempty"`
	StoreID    string                     `json:"storeId,omitempty"`
	StoreSet   string                     `json:"storeSet,omitempty"`
	StoreHost  string                     `json:"storeHost,omitempty"`
	StoreOK    bool                       `json:"storeOk"`
	StoreLight bool                       `json:"storeLight,omitempty"`
	StoreWhy   string                     `json:"storeWhy,omitempty"`
	Store      *report.NetGuardStoreState `json:"store,omitempty"`
	Pending    int                        `json:"pending"`
	Lost       int                        `json:"lost,omitempty"`
	Stored     int64                      `json:"stored"`
	Watched    int                        `json:"watched"`
	Week       map[string]int             `json:"week"`
	Month      map[string]int             `json:"month"`
	Alerts     int                        `json:"alerts"`
}

func ngAuditOK(a map[string]string, shares bool) *bool {
	if len(a) == 0 {
		return nil
	}
	on := func(k string) bool {
		v := strings.ToLower(a[k])
		return v != "" && !strings.Contains(v, "no auditing") && !strings.Contains(v, "нет аудита")
	}
	ok := on("logon") && (!shares || on("fileshare") && on("detailed"))
	return &ok
}

func (a *App) ngClientViewLocked(c *Client, now time.Time) ngClientView {
	set := c.NetGuard
	v := ngClientView{ID: c.ID, Name: c.Name, On: set.on(), Keep: set.keep(), Week: map[string]int{}, Month: map[string]int{}}
	if set != nil {
		v.Audit, v.Since, v.StoreSet = set.Audit, set.Since, set.Store
		for _, l := range set.Shares {
			v.Watched += len(l)
		}
	}
	if r := a.ngStoreAgentLocked(c, now); r != nil {
		v.StoreID, v.StoreHost, v.StoreLight = r.ID, r.Hostname, r.isLight()
		switch {
		case r.Report == nil || !r.Report.NetGuardOK:
			v.StoreWhy = "главный агент " + r.Hostname + " старой версии — обновите его до 1.0.309+, иначе журнал хранить негде"
		case now.Sub(r.LastSeen) > ngStoreOnline:
			v.StoreWhy = "главный агент " + r.Hostname + " не на связи с " + r.LastSeen.Local().Format("02.01 15:04") + " — события ждут в Zentrix CSL"
		default:
			v.StoreOK = true
		}
	} else {
		v.StoreWhy = "у организации нет главного агента — назначьте его (страница компьютера → «Главный агент сети»): журнал хранится на нём"
	}
	if st := a.ng[c.ID]; st != nil {
		v.Store, v.Pending, v.Lost, v.Stored = st.Store, len(st.Pending), st.Lost, st.Stored
		if st.Batch != nil {
			v.Pending += len(st.Batch.Items)
		}
		if v.Store != nil && v.Store.Err != "" && v.StoreOK {
			v.StoreWhy = "главный агент не смог записать журнал: " + v.Store.Err
		}
		w, m := now.AddDate(0, 0, -7).Format("2006-01-02"), now.AddDate(0, 0, -30).Format("2006-01-02")
		for d, ks := range st.Days {
			for k, n := range ks {
				if d >= w {
					v.Week[k] += n
				}
				if d >= m {
					v.Month[k] += n
				}
			}
		}
	}
	for _, al := range a.alerts {
		if al.Active && strings.HasPrefix(al.Key, "ng:"+c.ID+":") {
			v.Alerts++
		}
	}
	return v
}

// ngAgentsViewLocked: агенты организации с общими папками.
func (a *App) ngAgentsViewLocked(c *Client, st *ngState, now time.Time) []ngAgentView {
	var out []ngAgentView
	for _, r := range a.clientAgentsLocked(c.ID) {
		v := ngAgentView{ID: r.ID, Host: r.Hostname, Online: now.Sub(r.LastSeen) <= ngStoreOnline, Light: r.isLight(), Main: r.RelayPort > 0, PC: agentIsPC(r), Shares: []report.NetGuardShare{}, Watched: []string{}}
		if r.Report != nil {
			v.Collect, v.Version, v.IPs = r.Report.NetGuardCollect, r.Report.AgentVersion, r.Report.IPs
		}
		if c.NetGuard != nil {
			v.Watched = append(v.Watched, c.NetGuard.Shares[r.ID]...)
		}
		if st != nil {
			if ag := st.Agents[r.ID]; ag != nil {
				v.Shares, v.SharesAt, v.Audit, v.ReadAt, v.Err, v.Dropped = ag.Shares, ag.SharesAt, ag.Audit, ag.ReadAt, ag.Err, ag.Dropped
				v.AuditOK = ngAuditOK(ag.Audit, len(v.Watched) > 0)
			}
		}
		if v.Shares == nil {
			v.Shares = []report.NetGuardShare{}
		}
		if !v.Collect && !v.Main && len(v.Shares) == 0 && !strings.Contains(strings.ToLower(r.reportOS()), "windows") {
			continue // Linux без роли главного агента: контроль сети не ведёт
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (len(out[i].Shares) > 0) != (len(out[j].Shares) > 0) {
			return len(out[i].Shares) > 0
		}
		if out[i].PC != out[j].PC {
			return !out[i].PC
		}
		return strings.ToLower(out[i].Host) < strings.ToLower(out[j].Host)
	})
	return out
}

// ngScanAgentMap: адрес или имя компьютера → ID агента организации.
func (a *App) ngAgentByAddrLocked(c *Client) map[string]string {
	m := map[string]string{}
	for _, r := range a.clientAgentsLocked(c.ID) {
		m[strings.ToLower(r.Hostname)] = r.ID
		if ip := strings.TrimSpace(r.RemoteAddr); ip != "" {
			if h, _, err := net.SplitHostPort(ip); err == nil {
				ip = h
			}
			if _, ok := m[ip]; !ok {
				m[ip] = r.ID
			}
		}
		if r.Report != nil {
			for _, ip := range r.Report.IPs {
				if _, ok := m[ip]; !ok {
					m[ip] = r.ID
				}
			}
		}
	}
	return m
}

// GET /api/security/netguard.json[?client=ID]
func (a *App) apiNetGuardJSON(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	cid := r.URL.Query().Get("client")
	type clientRef struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	out := map[string]interface{}{"keepMin": report.NetGuardKeepMin, "keepMax": report.NetGuardKeepMax}
	var list []ngClientView
	var all []clientRef
	for _, c := range a.data.Clients {
		all = append(all, clientRef{c.ID, c.Name})
		if c.NetGuard != nil {
			list = append(list, a.ngClientViewLocked(c, now))
		}
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	sort.Slice(all, func(i, j int) bool { return strings.ToLower(all[i].Name) < strings.ToLower(all[j].Name) })
	if list == nil {
		list = []ngClientView{}
	}
	out["clients"], out["all"] = list, all
	if c := a.findClient(cid); c != nil {
		st := a.ng[c.ID]
		d := map[string]interface{}{"client": a.ngClientViewLocked(c, now), "agents": a.ngAgentsViewLocked(c, st, now)}
		recent := []report.NetGuardEvent{}
		if st != nil {
			for i := len(st.Recent) - 1; i >= 0; i-- {
				recent = append(recent, st.Recent[i])
			}
			if st.Scan != nil {
				byAddr := a.ngAgentByAddrLocked(c)
				type scanShare struct {
					report.NetGuardShare
					Agent string `json:"agent,omitempty"`
				}
				ss := make([]scanShare, 0, len(st.Scan.Shares))
				for _, s := range st.Scan.Shares {
					id := ""
					if s.Local {
						id = st.ScanAgent
					} else if x := byAddr[strings.ToLower(s.IP)]; x != "" {
						id = x
					} else {
						id = byAddr[strings.ToLower(s.Host)]
					}
					ss = append(ss, scanShare{s, id})
				}
				d["scan"] = map[string]interface{}{"at": st.ScanAt, "agent": st.ScanAgent, "shares": ss, "errors": st.Scan.Errors}
			}
			d["scanPending"], d["scanErr"] = st.scanReq != nil, st.scanErr
			d["queryPending"], d["queryErr"] = st.q != nil, st.qErr
			if st.q != nil {
				d["query"], d["queryAt"] = st.q, st.qAt
			}
			if st.Data != nil {
				d["data"], d["dataAt"] = st.Data, st.DataAt
			}
		}
		d["recent"] = recent
		if ls := a.lan[c.ID]; ls != nil {
			n := 0
			for _, dv := range ls.Devices {
				if dv.SMB {
					n++
				}
			}
			d["smbHosts"], d["lanScan"] = n, ls.LastScan
		}
		out["detail"] = d
	}
	writeJSON(w, out)
}

// ngCfgReq — POST security/netguard/cfg.
type ngCfgReq struct {
	Client string              `json:"client"`
	On     bool                `json:"on"`
	Keep   int                 `json:"keep"`
	Audit  bool                `json:"audit"`
	Store  string              `json:"store"`
	Shares map[string][]string `json:"shares"`
}

// netGuardRiskLocked: ослабление контроля сети в теле POST
// security/netguard/cfg (пустой — подтверждение не нужно). Под a.mu.
func (a *App) netGuardRiskLocked(body []byte) []string {
	var q ngCfgReq
	if len(body) == 0 || json.Unmarshal(body, &q) != nil {
		return nil
	}
	c := a.findClient(q.Client)
	if c == nil || !c.NetGuard.on() {
		return nil // включение — не ослабление
	}
	old := c.NetGuard
	var out []string
	if !q.On {
		return []string{"выключен контроль локальной сети организации «" + c.Name + "»"}
	}
	if q.Keep > 0 && clampNGKeep(q.Keep) < old.keep() {
		out = append(out, fmt.Sprintf("срок хранения журнала контроля сети уменьшен с %d до %d дн. (старые записи удалятся)", old.keep(), clampNGKeep(q.Keep)))
	}
	if old.Audit && !q.Audit {
		out = append(out, "агенты больше не включают аудит Windows для контроля сети")
	}
	var gone []string
	for id, l := range old.Shares {
		for _, s := range l {
			if !ngHas(q.Shares[id], s) {
				host := id
				if r := a.agents[id]; r != nil {
					host = r.Hostname
				}
				gone = append(gone, `\\`+host+`\`+s)
			}
		}
	}
	if len(gone) > 0 {
		sort.Strings(gone)
		out = append(out, "сняты с контроля общие папки: "+trimRunes(strings.Join(gone, ", "), 300))
	}
	if q.Store != old.Store && old.Store != "" {
		out = append(out, "сменён главный агент, хранящий журнал контроля сети")
	}
	return out
}

func clampNGKeep(d int) int {
	s := &NetGuardSet{Keep: d}
	return s.keep()
}

// POST security/netguard/cfg
func (a *App) apiNetGuardCfg(w http.ResponseWriter, r *http.Request) {
	var q ngCfgReq
	if err := readJSON(r, &q); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.findClient(q.Client)
	if c == nil {
		writeErr(w, 404, "клиент не найден")
		return
	}
	now := time.Now()
	old := c.NetGuard
	set := &NetGuardSet{On: q.On, Keep: clampNGKeep(q.Keep), Audit: q.Audit, Shares: map[string][]string{}}
	if old != nil {
		set.Since = old.Since
	}
	if q.On && (old == nil || !old.On) {
		set.Since = now
	}
	if q.Store != "" {
		if rec := a.agents[q.Store]; rec == nil || rec.ClientID != c.ID || rec.RelayPort <= 0 {
			writeErr(w, 400, "журнал хранится только на главном агенте этой организации")
			return
		}
		set.Store = q.Store
	}
	for id, l := range q.Shares {
		rec := a.agents[id]
		if rec == nil || rec.ClientID != c.ID || rec.isVirtual() {
			continue
		}
		seen := map[string]bool{}
		var names []string
		for _, s := range l {
			s = strings.TrimSpace(s)
			if s == "" || len([]rune(s)) > 80 || strings.ContainsAny(s, "\\/\r\n\t\"") || seen[strings.ToLower(s)] {
				continue
			}
			seen[strings.ToLower(s)] = true
			names = append(names, s)
		}
		if len(names) > ngSharesMax {
			names = names[:ngSharesMax]
		}
		if len(names) > 0 {
			sort.Slice(names, func(i, j int) bool { return strings.ToLower(names[i]) < strings.ToLower(names[j]) })
			set.Shares[id] = names
		}
	}
	c.NetGuard = set
	c.UpdatedAt = now
	var what []string
	what = append(what, map[bool]string{true: "включён", false: "выключен"}[set.On])
	what = append(what, fmt.Sprintf("хранение %d дн.", set.keep()))
	n := 0
	for _, l := range set.Shares {
		n += len(l)
	}
	what = append(what, fmt.Sprintf("общих папок под контролем: %d", n))
	if set.Audit {
		what = append(what, "агенты включают аудит Windows")
	}
	a.logLocked("info", c.ID, c.Name+": контроль локальной сети — "+what[0], strings.Join(what[1:], ", "))
	a.ngLocked(c.ID)
	a.ngDirty = true
	a.requestSave()
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	writeJSON(w, map[string]interface{}{"ok": true, "client": a.ngClientViewLocked(c, now)})
}

// POST security/netguard/scan {client}
func (a *App) apiNetGuardScan(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Client string `json:"client"`
	}
	if err := readJSON(r, &q); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.findClient(q.Client)
	if c == nil {
		writeErr(w, 404, "клиент не найден")
		return
	}
	now := time.Now()
	ag := a.ngScanAgentLocked(c, now)
	if ag == nil {
		writeErr(w, 400, "нет агента Windows полной версии 1.0.309+ на связи — опрашивать общие папки некому (лёгкая версия сеть не опрашивает)")
		return
	}
	var hosts []string
	if ls := a.lan[c.ID]; ls != nil {
		for _, d := range ls.Devices {
			if d.SMB && net.ParseIP(d.IP) != nil && now.Sub(d.LastSeen) < 7*24*time.Hour {
				hosts = append(hosts, d.IP)
			}
		}
	}
	sort.Strings(hosts)
	st := a.ngLocked(c.ID)
	st.scanReq = &report.NetGuardScanReq{ID: newID(), Hosts: hosts}
	st.scanReqAt, st.scanSent, st.scanErr, st.ScanAgent = now, time.Time{}, "", ag.ID
	writeJSON(w, map[string]interface{}{"ok": true, "agent": ag.Hostname, "hosts": len(hosts)})
}

// POST security/netguard/query — условия отчёта; ответ приходит со
// следующим отчётом главного агента (GET security/netguard.json → data).
func (a *App) apiNetGuardQuery(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Client string `json:"client"`
		From   string `json:"from"` // ГГГГ-ММ-ДД
		To     string `json:"to"`
		Q      string `json:"q"`
		Kind   string `json:"kind"`
		User   string `json:"user"`
		IP     string `json:"ip"`
		Share  string `json:"share"`
		Host   string `json:"host"`
	}
	if err := readJSON(r, &q); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.findClient(q.Client)
	if c == nil || c.NetGuard == nil {
		writeErr(w, 404, "контроль сети для этого клиента не настроен")
		return
	}
	now := time.Now()
	store := a.ngStoreAgentLocked(c, now)
	if store == nil || store.Report == nil || !store.Report.NetGuardOK {
		writeErr(w, 400, "журнал хранится на главном агенте — у организации его нет или он старой версии (нужна 1.0.309+)")
		return
	}
	from, err1 := time.ParseInLocation("2006-01-02", q.From, time.Local)
	to, err2 := time.ParseInLocation("2006-01-02", q.To, time.Local)
	if err1 != nil || err2 != nil {
		writeErr(w, 400, "укажите период (с … по …)")
		return
	}
	to = to.Add(24*time.Hour - time.Second)
	if to.Before(from) {
		from, to = to.Add(-24*time.Hour+time.Second), from.Add(24*time.Hour-time.Second)
	}
	if to.Sub(from) > (report.NetGuardKeepMax+1)*24*time.Hour {
		from = to.Add(-(report.NetGuardKeepMax + 1) * 24 * time.Hour)
	}
	if q.Kind != "" && !ngKnownKind(q.Kind) {
		q.Kind = ""
	}
	st := a.ngLocked(c.ID)
	st.q = &report.NetGuardQuery{ID: newID(), From: from.UTC(), To: to.UTC(), Q: trimRunes(q.Q, 200), Kind: q.Kind,
		User: trimRunes(q.User, 200), IP: trimRunes(q.IP, 60), Share: trimRunes(q.Share, 300), Host: trimRunes(q.Host, 100), Max: ngQueryItemsMax}
	st.qAt, st.qSent, st.qErr = now, time.Time{}, ""
	writeJSON(w, map[string]interface{}{"ok": true, "agent": store.Hostname, "interval": a.data.Settings.AgentInterval})
}

// GET /api/security/netguard?client=ID — интерактивный отчёт по последним
// данным, полученным от главного агента (сводки, графики, поиск и фильтры в
// странице — /netguard.js).
func (a *App) apiNetGuardReport(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	now := time.Now()
	c := a.findClient(r.URL.Query().Get("client"))
	if c == nil || c.NetGuard == nil {
		a.mu.RUnlock()
		http.Error(w, "контроль сети для этого клиента не настроен", 404)
		return
	}
	st := a.ng[c.ID]
	view := a.ngClientViewLocked(c, now)
	parties := a.partiesLocked(c)
	var data *report.NetGuardData
	var dataAt time.Time
	if st != nil {
		data, dataAt = st.Data, st.DataAt
	}
	a.mu.RUnlock()
	payload := map[string]interface{}{"client": view, "data": data, "dataAt": dataAt, "generated": now}
	b, err := json.Marshal(payload) // < > & экранируются: </script> в данных невозможен
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	rng := "отчёт ещё не сформирован"
	if data != nil {
		rng = data.From.Local().Format("02.01.2006") + " — " + data.To.Local().Format("02.01.2006")
	}
	tdata := struct {
		Scope, Range, Generated, Version string
		JSON                             template.JS
		Parties                          docParties
	}{c.Name, rng, now.Format("02.01.2006 15:04"), version.Version, template.JS(b), parties}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := netGuardTmpl.Execute(w, tdata); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}

var netGuardTmpl = template.Must(template.New("netguard").Funcs(letterFuncs).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Контроль локальной сети — {{.Scope}} — {{.Range}}</title>
<link rel="icon" type="image/png" href="/favicon.png">
<link rel="stylesheet" href="/secreport.css"><link rel="stylesheet" href="/netguard.css"></head><body>
<header class="sr-hero">
  <div class="sr-bar sr-noprint">
    <div class="sr-brand"><img src="/favicon.png" alt=""><span>Zentrix <b>CSL</b></span><i>LAN Guard</i></div>
    <div class="sr-ctl"><button type="button" class="sr-btn" id="nm-print">Печать / PDF</button></div>
  </div>
  <div class="sr-hero-in">
    <div class="sr-title">
      <div class="sr-kicker">Интерактивный отчёт · расследование событий сети</div>
      <h1>Контроль локальной сети</h1>
      <div class="sr-sub">{{.Scope}} · {{.Range}}</div>
    </div>
    <div class="sr-parties">{{partiesHead .Parties (print "сформирован " .Generated)}}</div>
  </div>
  <div class="sr-kpis" id="sr-kpis"></div>
</header>
<main class="sr-page">
  <div id="sr-root"><div class="sr-loading">Строим отчёт…</div></div>
  {{reportFoot}}
</main>
<script type="application/json" id="nm-ng-data">{{.JSON}}</script>
<script src="/netguard.js"></script>
<script src="/print.js"></script>
</body></html>`))
