package admin

// Внешнее сканирование портов (1.0.50, пункт 8 плана).
//
// Zentrix CSL сам проверяет внешний IP офиса клиента (Client.ExternalIP) —
// какие из типовых портов отвечают «снаружи», как это видел бы взломщик из
// интернета. Сторонние сервисы не используются: TCP-connect с коротким
// таймаутом (2 с), 8 соединений одновременно, фиксированный список портов.
// Кнопка «Проверить сейчас» на карточке клиента; раз в неделю проверка
// повторяется автоматически (по одному клиенту за раз), и если снаружи
// открыты опасные порты (RDP, SMB, Winbox, базы данных, VNC…), поднимается
// тревога «предупреждение» с инцидентом и уведомлением в Telegram, пока
// порты не закроют.
//
// Результаты хранятся в data.json (ExtPorts) и показываются на вкладке
// «Узлы и состояние» карточки клиента. Адрес проверяется один и тот же,
// который задал администратор: приватный или VPN-адрес (Radmin 26.x,
// CGNAT/Tailscale 100.64/10) помечается предупреждением «проверка идёт не
// из интернета» — результат всё равно полезен, но отличается от того, что
// видит настоящий снаружи подключающийся.

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// extPortDef: одна строка списка сканируемых портов.
type extPortDef struct {
	Port   int
	Name   string
	Danger bool
}

// extPortList: типовые порты, которые не должно быть видно из интернета
// (Danger), и порты, открытость которых обычно осознанная (почта, сайт, VPN).
var extPortList = []extPortDef{
	{21, "FTP", true},
	{22, "SSH", false},
	{23, "Telnet", true},
	{25, "SMTP", false},
	{53, "DNS", false},
	{80, "HTTP", false},
	{110, "POP3", false},
	{135, "RPC (Windows)", true},
	{139, "NetBIOS", true},
	{143, "IMAP", false},
	{443, "HTTPS", false},
	{445, "SMB", true},
	{465, "SMTPS", false},
	{587, "SMTP (STARTTLS)", false},
	{993, "IMAPS", false},
	{995, "POP3S", false},
	{1433, "MS SQL", true},
	{1723, "PPTP VPN", false},
	{3306, "MySQL", true},
	{3389, "RDP", true},
	{5060, "SIP", true},
	{5432, "PostgreSQL", true},
	{5900, "VNC", true},
	{6379, "Redis", true},
	{8080, "HTTP (панель)", false},
	{8291, "Winbox (MikroTik)", true},
	{8728, "RouterOS API", true},
}

const (
	extScanTimeout     = 2 * time.Second    // на один порт
	extScanWorkers     = 8                  // одновременных соединений
	extScanEvery       = 7 * 24 * time.Hour // автоматическая перепроверка
	extScanHostNameMax = 255
)

// ExtPortState: результат по одному порту.
type ExtPortState struct {
	Port     int    `json:"port"`
	Name     string `json:"name"`
	Open     bool   `json:"open"`
	Filtered bool   `json:"filtered,omitempty"` // нет ответа за таймаут — обычно файрвол
	Danger   bool   `json:"danger,omitempty"`   // не должен быть виден из интернета
}

// ExtScanResult: результат проверки внешнего IP клиента.
type ExtScanResult struct {
	At         time.Time      `json:"at"`
	Target     string         `json:"target"`
	Source     string         `json:"source,omitempty"` // manual, auto
	DurationMS int64          `json:"durationMs"`
	Ports      []ExtPortState `json:"ports"`
	Inside     bool           `json:"inside,omitempty"` // приватный адрес — проверка не из интернета
	VPN        bool           `json:"vpn,omitempty"`    // адрес VPN (Radmin 26.x, CGNAT/Tailscale)
}

// openByDanger делит открытые порты на опасные и остальные.
func (r *ExtScanResult) openByDanger() (danger, other []ExtPortState) {
	for _, p := range r.Ports {
		if !p.Open {
			continue
		}
		if p.Danger {
			danger = append(danger, p)
		} else {
			other = append(other, p)
		}
	}
	return
}

// extOpenSummary: «3389 (RDP), 445 (SMB)».
func extOpenSummary(ports []ExtPortState) string {
	parts := []string{}
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p.Port)+" ("+p.Name+")")
	}
	return strings.Join(parts, ", ")
}

// extTargetClean нормализует адрес из поля «Внешний IP офиса»: пробелы и
// схема долой, порт отрезается (сканируем список портов целиком). ok=false —
// адрес не похож на IP или имя.
func extTargetClean(s string) (string, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "http://")
	s = strings.TrimPrefix(s, "https://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > extScanHostNameMax {
		return "", false
	}
	if ip := net.ParseIP(s); ip != nil {
		return s, true
	}
	// имя: буквы, цифры, точка, дефис; хотя бы одна точка или это одно слово
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return "", false
		}
	}
	return s, true
}

// extIPClass: приватный адрес (проверка изнутри сети) и VPN-адрес
// (Radmin 26.x, CGNAT 100.64/10 — проверка по туннелю).
func extIPClass(target string) (inside, vpn bool) {
	ip := net.ParseIP(target)
	if ip == nil {
		return false, false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true, false
	}
	if v4 := ip.To4(); v4 != nil && (v4[0] == 26 || (v4[0] == 100 && v4[1]&0xc0 == 64)) {
		return false, true
	}
	return false, false
}

// scanExtPorts проверяет типовые порты на target (TCP-connect). Адрес уже
// очищен extTargetClean. Ошибка таймаута — «фильтруется», остальное —
// «закрыто».
func scanExtPorts(target string, ports []extPortDef) *ExtScanResult {
	started := time.Now()
	states := make([]ExtPortState, len(ports))
	for i, def := range ports {
		states[i] = ExtPortState{Port: def.Port, Name: def.Name, Danger: def.Danger}
	}
	var mu sync.Mutex
	next := 0
	worker := func() {
		for {
			mu.Lock()
			i := next
			next++
			mu.Unlock()
			if i >= len(ports) {
				return
			}
			addr := net.JoinHostPort(target, strconv.Itoa(ports[i].Port))
			d := net.Dialer{Timeout: extScanTimeout}
			ctx, cancel := context.WithTimeout(context.Background(), extScanTimeout+time.Second)
			conn, err := d.DialContext(ctx, "tcp", addr)
			cancel()
			mu.Lock()
			switch {
			case err == nil:
				conn.Close()
				states[i].Open = true
			case isDialTimeout(err):
				states[i].Filtered = true
			}
			mu.Unlock()
		}
	}
	var wg sync.WaitGroup
	for w := 0; w < extScanWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			worker()
		}()
	}
	wg.Wait()
	sort.SliceStable(states, func(i, j int) bool { return states[i].Port < states[j].Port })
	inside, vpn := extIPClass(target)
	return &ExtScanResult{At: time.Now(), Target: target, DurationMS: time.Since(started).Milliseconds(),
		Ports: states, Inside: inside, VPN: vpn}
}

// isDialTimeout: соединение не получило ответа (дропнут пакетом файрвола).
func isDialTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// applyExtScanLocked сохраняет результат проверки и обновляет журнал и
// тревогу «открытые снаружи порты» (a.mu held). Автопроверка пишет в журнал
// только когда набор открытых портов изменился.
func (a *App) applyExtScanLocked(c *Client, res *ExtScanResult) {
	if a.extScans == nil {
		a.extScans = map[string]*ExtScanResult{}
	}
	prev := a.extScans[c.ID]
	a.extScans[c.ID] = res

	danger, other := res.openByDanger()
	msg := "Адрес " + res.Target + ". "
	switch {
	case len(danger) > 0:
		msg += "Открыты снаружи: " + extOpenSummary(danger)
		if len(other) > 0 {
			msg += "; также " + extOpenSummary(other)
		}
		msg += ". Закройте эти службы из интернета: пробросьте VPN или ограничите доступ по IP в файрволе."
	case len(other) > 0:
		msg += "Опасных портов не видно; открыты " + extOpenSummary(other) + "."
	default:
		msg += "Все типовые порты закрыты или фильтруются файрволом."
	}

	what := ""
	if prev == nil || extOpenSetsDiffer(prev, res) || res.Source == "manual" {
		if res.Source == "manual" {
			what = "Проверка внешних портов: " + c.Name
		} else {
			what = "Автопроверка внешних портов: " + c.Name
		}
	}
	if what != "" {
		a.logLocked(sevOfExtScan(danger), c.ID, what, msg)
	}

	key := "extports:" + c.ID
	if len(danger) > 0 {
		if c.IsPaused(time.Now()) {
			// обслуживание: тревога не поднимается (raiseLocked сам бы снёс её
			// с молчаливым resolve, поэтому не трогаем ничего)
			return
		}
		a.raiseLocked(alertSpec{Key: key, ClientID: c.ID, Severity: "warning",
			Title:   c.Name + ": службы видны из интернета",
			Message: msg})
	} else {
		a.resolveLocked(key, c.Name+": открытые снаружи порты закрыты", false)
	}
}

// extOpenSetsDiffer: набор открытых портов изменился с прошлой проверки.
func extOpenSetsDiffer(prev, res *ExtScanResult) bool {
	key := func(r *ExtScanResult) string {
		var ports []int
		for _, p := range r.Ports {
			if p.Open {
				ports = append(ports, p.Port)
			}
		}
		sort.Ints(ports)
		return fmt.Sprint(ports)
	}
	return key(prev) != key(res)
}

func sevOfExtScan(danger []ExtPortState) string {
	if len(danger) > 0 {
		return "warning"
	}
	return "info"
}

// extPortsCheck: раз в час берёт клиента с самым старым результатом проверки
// (или без него) и проверяет заново — так список из девяти клиентов
// перепроверяется за несколько минут раз в неделю.
func (a *App) extPortsCheck(now time.Time) {
	a.mu.Lock()
	if now.Sub(a.extTick) < time.Hour {
		a.mu.Unlock()
		return
	}
	a.extTick = now
	var pick *Client
	var oldest time.Time
	for _, c := range a.data.Clients {
		if strings.TrimSpace(c.ExternalIP) == "" || c.IsPaused(now) {
			continue
		}
		at := time.Time{}
		if res := a.extScans[c.ID]; res != nil {
			at = res.At
			if now.Sub(at) < extScanEvery {
				continue
			}
		}
		if pick == nil || at.Before(oldest) { // без результата (at=0) — первым
			pick, oldest = c, at
		}
	}
	if pick == nil {
		a.mu.Unlock()
		return
	}
	target, ok := extTargetClean(pick.ExternalIP)
	clientID := pick.ID
	a.mu.Unlock()
	if !ok {
		return
	}
	res := scanExtPorts(target, extPortList)
	res.Source = "auto"
	a.mu.Lock()
	if c := a.findClient(clientID); c != nil {
		a.applyExtScanLocked(c, res)
	}
	a.mu.Unlock()
	a.requestSave()
}

// ---------------------------------------------------------------- API

// apiPortScan: GET /api/portscan?client=ID — последний результат (или null);
// POST /api/portscan {id} — проверить сейчас (синхронно, до ~12 с).
func (a *App) apiPortScan(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		a.mu.RLock()
		var res *ExtScanResult
		if c := a.findClient(r.URL.Query().Get("client")); c != nil {
			res = a.extScans[c.ID]
		}
		a.mu.RUnlock()
		if res == nil {
			writeJSON(w, map[string]interface{}{"scan": nil})
			return
		}
		writeJSON(w, map[string]interface{}{"scan": res})
	case "POST":
		var req struct {
			ID string `json:"id"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, "неверные данные: "+err.Error())
			return
		}
		a.mu.RLock()
		c := a.findClient(req.ID)
		if c == nil {
			a.mu.RUnlock()
			writeErr(w, 404, "клиент не найден")
			return
		}
		target, ok := extTargetClean(c.ExternalIP)
		a.mu.RUnlock()
		if !ok {
			writeErr(w, 400, "не задан внешний IP офиса: укажите его в карточке клиента («Редактировать» → «Внешний IP офиса»)")
			return
		}
		res := scanExtPorts(target, extPortList)
		res.Source = "manual"
		a.mu.Lock()
		if c := a.findClient(req.ID); c != nil {
			a.applyExtScanLocked(c, res)
		}
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, res)
	default:
		writeErr(w, 405, "method not allowed")
	}
}

// extScanHostnameRe — для тестов (валидация имени).
var extScanHostnameRe = regexp.MustCompile(`^[A-Za-z0-9.\-_]+$`)
