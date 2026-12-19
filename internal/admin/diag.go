package admin

import (
	"context"
	"fmt"
	"html"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/probe"
	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Automatic diagnostics: when a host goes down Zentrix CSL finds out why —
// is the internet of this computer working, does the name resolve, does the
// host answer ping while a service is down, where the route breaks, is the
// client's agent still online (= the office has power and internet), are
// other clients of the same provider down at the same time. The result is a
// list of steps and a short verdict shown with the alert, in the incident
// and in Telegram.

// DiagStep is one diagnostic test.
type DiagStep struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, fail, warn, info
	Detail string `json:"detail"`
}

// DiagHop is one traceroute hop.
type DiagHop struct {
	N    int     `json:"n"`
	Addr string  `json:"addr,omitempty"` // empty = no answer
	Name string  `json:"name,omitempty"` // reverse DNS
	Ms   float64 `json:"ms,omitempty"`
	Dest bool    `json:"dest,omitempty"` // the destination answered
}

// Diag is the diagnostics of one host.
type Diag struct {
	HostID   string     `json:"hostId"`
	ClientID string     `json:"clientId"`
	Host     string     `json:"host"`
	Target   string     `json:"target"`
	Auto     bool       `json:"auto"`
	Running  bool       `json:"running"`
	Started  time.Time  `json:"started"`
	Finished time.Time  `json:"finished,omitempty"`
	Steps    []DiagStep `json:"steps"`
	Hops     []DiagHop  `json:"hops,omitempty"`
	Verdict  string     `json:"verdict"`
	Advice   string     `json:"advice,omitempty"`
	tg       bool       // requested from Telegram: send the result there
}

// diagSnapshot is what the diagnostics needs to know about the rest of the
// state (taken under the lock, used without it).
type diagSnapshot struct {
	client     Client
	host       Host
	since      time.Time // start of the outage
	lastChecks []CheckResult
	agents     []diagAgent
	others     []diagOther // other clients down at the same time
	s          Settings
}

type diagAgent struct {
	Name     string
	LastSeen time.Time
	Online   bool
}

type diagOther struct {
	Client, ISP string
}

// startDiagLocked starts the diagnostics of a host unless it is already
// running or was done for the current outage (a.mu must be held).
func (a *App) startDiagLocked(c *Client, h Host, auto, tg bool) bool {
	if a.diags == nil {
		a.diags = map[string]*Diag{}
	}
	st := a.status[h.ID]
	if d := a.diags[h.ID]; d != nil {
		if d.Running {
			return false
		}
		if auto && st != nil && !d.Started.Before(st.Since) {
			return false // already diagnosed during this outage
		}
	}
	if auto && a.data.Settings.DiagOff {
		return false
	}
	snap := diagSnapshot{client: *c, host: h, s: a.data.Settings}
	snap.client.Hosts = nil
	if st != nil {
		snap.since = st.Since
		snap.lastChecks = append([]CheckResult(nil), st.Checks...)
	}
	if snap.since.IsZero() || (st != nil && st.State != "down") {
		snap.since = time.Now()
	}
	online := time.Duration(3*a.data.Settings.AgentInterval) * time.Second
	if online < 3*time.Minute {
		online = 3 * time.Minute
	}
	now := time.Now()
	for _, r := range a.agents {
		if r.ClientID != c.ID || r.isVirtual() {
			continue
		}
		if h.Agent != "" && h.Conn == "agent" && !strings.EqualFold(h.Agent, r.Hostname) {
			continue
		}
		snap.agents = append(snap.agents, diagAgent{Name: r.Hostname, LastSeen: r.LastSeen, Online: now.Sub(r.LastSeen) < online})
	}
	sort.Slice(snap.agents, func(i, j int) bool { return snap.agents[i].LastSeen.After(snap.agents[j].LastSeen) })
	seen := map[string]bool{}
	for _, al := range a.alerts {
		if !al.Active || al.Severity != "critical" || !strings.HasPrefix(al.Key, "host:") || al.ClientID == c.ID || al.ClientID == "" || seen[al.ClientID] {
			continue
		}
		if d := al.Since.Sub(snap.since); d > 15*time.Minute || d < -15*time.Minute {
			continue
		}
		if oc := a.findClient(al.ClientID); oc != nil {
			seen[al.ClientID] = true
			snap.others = append(snap.others, diagOther{Client: oc.Name, ISP: strings.TrimSpace(oc.ISP)})
		}
	}
	d := &Diag{HostID: h.ID, ClientID: c.ID, Host: h.Name, Auto: auto, Running: true, Started: now, tg: tg}
	a.diags[h.ID] = d
	go a.runDiag(d, snap)
	return true
}

// DiagNow starts the diagnostics of a host on request.
func (a *App) DiagNow(hostID string) (*Diag, error) { return a.diagNow(hostID, false) }

// DiagNowTelegram starts the diagnostics and sends the result to Telegram.
func (a *App) DiagNowTelegram(hostID string) (*Diag, error) { return a.diagNow(hostID, true) }

func (a *App) diagNow(hostID string, tg bool) (*Diag, error) {
	a.mu.Lock()
	for _, c := range a.data.Clients {
		for _, h := range c.Hosts {
			if h.ID == hostID {
				a.startDiagLocked(c, *h, false, tg)
				a.mu.Unlock()
				return a.diagFor(hostID), nil
			}
		}
	}
	a.mu.Unlock()
	return nil, fmt.Errorf("узел не найден")
}

// diagFor returns a copy of the diagnostics of a host.
func (a *App) diagFor(hostID string) *Diag {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if d := a.diags[hostID]; d != nil {
		cp := *d
		cp.Steps = append([]DiagStep(nil), d.Steps...)
		cp.Hops = append([]DiagHop(nil), d.Hops...)
		return &cp
	}
	return nil
}

// diagRunner holds the network functions (replaced in tests).
type diagRunner struct {
	internet func() bool
	gateway  func() (net.IP, error)
	ping     func(ip, src net.IP, timeout time.Duration) (time.Duration, error)
	pingTTL  func(dst, src net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error)
	lookup   func(ctx context.Context, server, host string) ([]string, error)
	tcp      func(ctx context.Context, ip string, port int, src net.IP, timeout time.Duration) CheckResult
	http     func(ctx context.Context, url, ip string, src net.IP, timeout time.Duration) CheckResult
	rdns     func(ctx context.Context, ip string) string
	routes   func(h *Host) ([]route, error)
}

func (a *App) diagNet() diagRunner {
	if a.diagNetFn != nil {
		return *a.diagNetFn
	}
	return diagRunner{
		internet: a.internetOK,
		gateway:  func() (net.IP, error) { return winapi.DefaultGateway(nil) },
		ping:     winapi.Ping,
		pingTTL:  winapi.PingTTL,
		lookup:   lookupVia,
		tcp: func(ctx context.Context, ip string, port int, src net.IP, timeout time.Duration) CheckResult {
			return probe.TCP(ctx, ip, port, src, timeout)
		},
		http: func(ctx context.Context, u, ip string, src net.IP, timeout time.Duration) CheckResult {
			return probe.HTTP(ctx, u, ip, src, timeout)
		},
		rdns: func(ctx context.Context, ip string) string {
			names, err := net.DefaultResolver.LookupAddr(ctx, ip)
			if err != nil || len(names) == 0 {
				return ""
			}
			return strings.TrimSuffix(names[0], ".")
		},
		routes: hostRoutes,
	}
}

// lookupVia resolves host through a DNS server ("" = system resolver).
func lookupVia(ctx context.Context, server, host string) ([]string, error) {
	r := net.DefaultResolver
	if server != "" {
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		}}
	}
	ips, err := r.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			out = append(out, ip.IP.String())
		}
	}
	sort.Strings(out)
	return out, nil
}

func (a *App) runDiag(d *Diag, snap diagSnapshot) {
	res := diagnose(a.diagNet(), snap)
	now := time.Now()
	a.mu.Lock()
	d.Steps, d.Hops, d.Verdict, d.Advice, d.Target = res.Steps, res.Hops, res.Verdict, res.Advice, res.Target
	d.Running, d.Finished = false, now
	if st := a.status[snap.host.ID]; st != nil && st.State == "down" {
		st.Diag = d.Verdict
	}
	var al *Alert
	for _, x := range a.alerts {
		if x.Active && x.Key == "host:"+snap.host.ID {
			al = x
		}
	}
	notify := d.tg && a.data.Settings.TelegramEnabled
	if al != nil {
		cp := *d
		al.Diag = &cp
		if in := a.findIncident(al.IncidentID); in != nil {
			in.Diagnosis = d.Verdict
			a.requestIncSave()
		}
		notify = notify || (d.Auto && a.data.Settings.TelegramEnabled && !a.data.Settings.DiagTelegramOff)
	}
	var incID string
	if al != nil {
		incID = al.IncidentID
	}
	text := ""
	if notify {
		title := snap.client.Name + ": " + snap.host.Name
		if al != nil {
			title = al.Title
		}
		text = diagTelegramText(title, d)
	}
	a.mu.Unlock()
	if notify {
		// a follow-up of the alert message: always without sound
		a.sendTelegramThread(incID, text, true)
	}
}

// diagnose runs the tests. It does not touch the App state.
func diagnose(n diagRunner, snap diagSnapshot) Diag {
	var out Diag
	h := snap.host
	step := func(name, status, detail string) {
		out.Steps = append(out.Steps, DiagStep{Name: name, Status: status, Detail: detail})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	timeout := time.Duration(h.Timeout) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Duration(snap.s.DefaultTimeout) * time.Millisecond
	}
	if timeout < time.Second {
		timeout = time.Second
	}

	// --- the client's agents: is the office alive?
	agentOnline, agentLost := "", ""
	var agentLostAt time.Time
	for _, ag := range snap.agents {
		if ag.Online {
			agentOnline = ag.Name
			break
		}
	}
	if agentOnline == "" && len(snap.agents) > 0 {
		agentLost, agentLostAt = snap.agents[0].Name, snap.agents[0].LastSeen
	}
	agentStep := func() {
		switch {
		case agentOnline != "":
			ag := snap.agents[0]
			step("Агент клиента", "ok", fmt.Sprintf("«%s» на связи (%s назад) — в офисе есть электричество и интернет", ag.Name, humanDuration(time.Since(ag.LastSeen))))
		case agentLost != "":
			when := agentLostAt.Format("15:04")
			if time.Since(agentLostAt) > 20*time.Hour {
				when = agentLostAt.Format("02.01 15:04")
			}
			msg := fmt.Sprintf("«%s» не на связи с %s", agentLost, when)
			if dd := agentLostAt.Sub(snap.since); dd < 10*time.Minute && dd > -10*time.Minute {
				msg += " — пропал одновременно со сбоем"
			}
			step("Агент клиента", "fail", msg)
		}
	}

	// --- devices checked by the agent: nothing to test from here
	if h.Conn == "agent" {
		out.Target = h.Address
		agentStep()
		for _, c := range snap.lastChecks {
			st := "ok"
			if !c.OK {
				st = "fail"
			}
			step("Проверка агентом: "+c.Name, st, nz(c.Error, fmt.Sprintf("%.0f мс", c.Ms)))
		}
		switch {
		case agentOnline != "":
			out.Verdict = "Агент на связи, но устройство не отвечает в локальной сети: оно выключено, отключено от сети (кабель, коммутатор, Wi‑Fi) или сменило IP-адрес."
			out.Advice = "Попросите сотрудника проверить питание и кабель устройства; если адрес раздаётся по DHCP — закрепите его на роутере."
		case agentLost != "":
			out.Verdict = "Агент, который проверяет устройство, сам не на связи — состояние устройства неизвестно."
		default:
			out.Verdict = "Устройство не отвечает в локальной сети клиента."
		}
		return out
	}

	// --- this computer: internet and gateway
	netOK := n.internet()
	if netOK {
		step("Интернет на компьютере Zentrix CSL", "ok", "есть")
	} else {
		step("Интернет на компьютере Zentrix CSL", "fail", "нет связи с 1.1.1.1, 8.8.8.8, 77.88.8.8")
	}
	if gw, err := n.gateway(); err == nil {
		if rtt, err := n.ping(gw, nil, time.Second); err == nil {
			step("Шлюз компьютера Zentrix CSL", "ok", fmt.Sprintf("%s отвечает, %s", gw, msText(rtt)))
		} else {
			st := "warn"
			if !netOK {
				st = "fail"
			}
			step("Шлюз компьютера Zentrix CSL", st, fmt.Sprintf("%s не отвечает на ping", gw))
		}
	}

	// --- route: direct or through a VPN of this computer
	routes, rerr := n.routes(&h)
	if rerr != nil {
		if dn, ok := vpn.IsDown(rerr); ok {
			step("VPN", "fail", dn.Label()+" не подключён на этом компьютере")
			out.Verdict = dn.Label() + " на компьютере Zentrix CSL не подключён — узел проверить невозможно."
			out.Advice = "Подключите VPN на этом компьютере."
			return out
		}
		step("Адрес", "fail", rerr.Error())
		out.Verdict = "Не удалось определить адрес узла: " + rerr.Error()
		return out
	}
	rt := routes[0]
	if rt.via == "vpn" {
		step("VPN", "ok", rt.label+" подключён, адрес этого компьютера "+rt.src.String())
	}

	// --- DNS
	target := rt.addr
	dnsFail, dnsSplit := false, false
	if net.ParseIP(target) == nil {
		type ans struct {
			srv  string
			ips  []string
			err  error
			name string
		}
		servers := []struct{ ip, name string }{{"", "системный DNS"}, {"8.8.8.8", "Google 8.8.8.8"}, {"77.88.8.8", "Яндекс 77.88.8.8"}}
		res := make([]ans, len(servers))
		var wg sync.WaitGroup
		for i, sv := range servers {
			wg.Add(1)
			go func(i int, ip, name string) {
				defer wg.Done()
				c2, cl := context.WithTimeout(ctx, 4*time.Second)
				defer cl()
				ips, err := n.lookup(c2, ip, target)
				res[i] = ans{ip, ips, err, name}
			}(i, sv.ip, sv.name)
		}
		wg.Wait()
		var parts []string
		answers := map[string]bool{}
		notFound := 0
		for _, r := range res {
			if r.err != nil {
				msg := "ошибка"
				if de, ok := r.err.(*net.DNSError); ok && de.IsNotFound {
					msg = "имя не найдено"
					notFound++
				} else if de, ok := r.err.(*net.DNSError); ok && de.IsTimeout {
					msg = "нет ответа"
				}
				parts = append(parts, r.name+": "+msg)
				continue
			}
			if len(r.ips) == 0 {
				parts = append(parts, r.name+": нет IPv4")
				continue
			}
			answers[strings.Join(r.ips, ",")] = true
			parts = append(parts, r.name+": "+strings.Join(r.ips, ", "))
		}
		switch {
		case len(answers) == 0:
			dnsFail = true
			step("DNS «"+target+"»", "fail", strings.Join(parts, "; "))
		case len(answers) > 1:
			dnsSplit = true
			step("DNS «"+target+"»", "warn", "разные ответы — "+strings.Join(parts, "; "))
		default:
			step("DNS «"+target+"»", "ok", strings.Join(parts, "; "))
		}
		if notFound > 0 && len(answers) == 0 {
			dnsFail = true
		}
		for _, r := range res {
			if len(r.ips) > 0 {
				target = r.ips[0]
				break
			}
		}
	}
	out.Target = target
	ip := net.ParseIP(target)
	if dnsFail || ip == nil {
		agentStep()
		out.Verdict = "Имя «" + rt.addr + "» не находится в DNS — проверьте, продлён ли домен и работает ли DDNS роутера (например, *.sn.mynetname.net, KeenDNS)."
		out.Advice = "Пока имя не работает, можно временно указать у узла внешний IP-адрес."
		return out
	}

	// --- ping x4
	okN := 0
	var sum time.Duration
	for i := 0; i < 4; i++ {
		if rtt, err := n.ping(ip, rt.src, timeout); err == nil {
			okN++
			sum += rtt
		}
	}
	pingOK := okN > 0
	switch {
	case okN == 4:
		step("Ping "+target, "ok", "4 из 4, в среднем "+msText(sum/4))
	case okN > 0:
		step("Ping "+target, "warn", fmt.Sprintf("%d из 4 — потери %d%%, %s", okN, (4-okN)*25, msText(sum/time.Duration(okN))))
	default:
		step("Ping "+target, "fail", "0 из 4 — не отвечает")
	}

	// --- services
	var badSvc, goodSvc []string
	refused := false
	for _, p := range parsePorts(h.TCPPorts) {
		r := n.tcp(ctx, target, p, rt.src, timeout)
		name := "tcp/" + strconv.Itoa(p) + portName(p)
		if r.OK {
			goodSvc = append(goodSvc, name)
			step("Порт "+name, "ok", "открыт, "+fmt.Sprintf("%.0f мс", r.Ms))
		} else {
			badSvc = append(badSvc, name)
			if strings.Contains(r.Error, "отклонено") {
				refused = true
				step("Порт "+name, "fail", "соединение отклонено — узел в сети, служба не принимает подключения")
			} else {
				step("Порт "+name, "fail", nz(r.Error, "нет ответа"))
			}
		}
	}
	if u := strings.TrimSpace(h.HTTPURL); u != "" {
		r := n.http(ctx, u, target, rt.src, timeout+3*time.Second)
		if r.OK {
			goodSvc = append(goodSvc, "веб")
			step("HTTP", "ok", fmt.Sprintf("%.0f мс", r.Ms))
		} else {
			badSvc = append(badSvc, "веб ("+trimRunes(u, 60)+")")
			step("HTTP", "fail", nz(r.Error, "нет ответа"))
		}
	}

	// --- traceroute
	var lastHop *DiagHop
	reached := false
	if !pingOK || len(badSvc) == 0 {
		out.Hops = traceroute(ctx, n, ip, rt.src)
		for i := range out.Hops {
			if out.Hops[i].Addr != "" {
				lastHop = &out.Hops[i]
			}
			if out.Hops[i].Dest {
				reached = true
			}
		}
		switch {
		case reached:
			step("Маршрут", "ok", fmt.Sprintf("узел достижим, переходов: %d", len(out.Hops)))
		case lastHop != nil:
			step("Маршрут", "fail", fmt.Sprintf("обрывается после перехода %d: %s", lastHop.N, hopText(*lastHop)))
		default:
			step("Маршрут", "fail", "ни один переход не ответил")
		}
	}

	agentStep()

	// --- other clients at the same time
	sameISP := 0
	isp := strings.TrimSpace(snap.client.ISP)
	var names, ispNames []string
	for _, o := range snap.others {
		names = append(names, o.Client)
		if isp != "" && strings.EqualFold(o.ISP, isp) {
			sameISP++
			ispNames = append(ispNames, o.Client)
		}
	}
	if len(snap.others) > 0 {
		msg := fmt.Sprintf("одновременно недоступны ещё %d: %s", len(snap.others), trimRunes(strings.Join(names, ", "), 160))
		if sameISP > 0 {
			msg += fmt.Sprintf(" (у %d тот же провайдер «%s»)", sameISP, isp)
		}
		st := "info"
		if sameISP > 0 || len(snap.others) >= 2 {
			st = "warn"
		}
		step("Другие клиенты", st, msg)
	}

	// --- verdict
	ispCall := ""
	if isp != "" {
		ispCall = "Провайдер клиента: " + isp
		if snap.client.ISPPhone != "" {
			ispCall += ", тел. " + snap.client.ISPPhone
		}
		if snap.client.ISPContract != "" {
			ispCall += ", договор " + snap.client.ISPContract
		}
		ispCall += "."
	}
	contact := ""
	for _, ct := range snap.client.Contacts {
		if ct.Phone != "" {
			contact = "Позвоните: " + ct.Name + " " + ct.Phone + "."
			break
		}
	}
	isRouter := h.Kind == "router" || h.ParentID == ""
	switch {
	case !netOK:
		out.Verdict = "Нет интернета на компьютере Zentrix CSL — проблема на вашей стороне, а не у клиента."
		out.Advice = "Проверьте подключение этого компьютера и его роутер."
	case pingOK && len(badSvc) > 0:
		what := strings.Join(badSvc, ", ")
		if refused {
			out.Verdict = "Узел включён и отвечает на ping, но служба не принимает подключения: " + what + "."
			out.Advice = "Перезапустите службу или сервер; если это проброс порта на роутере — проверьте правило NAT."
		} else {
			out.Verdict = "Узел отвечает на ping, но не отвечает служба: " + what + " — служба зависла, порт закрыт брандмауэром или сломан проброс порта."
			out.Advice = "Проверьте службу на сервере и правило проброса порта на роутере."
		}
	case !pingOK && len(goodSvc) > 0:
		out.Verdict = "Службы работают (" + strings.Join(goodSvc, ", ") + "), не отвечает только ping — вероятно, ICMP запрещён брандмауэром."
		out.Advice = "Отключите проверку ping у узла или разрешите ICMP на роутере."
	case pingOK:
		out.Verdict = "Сейчас узел отвечает — сбой был кратковременным или уже устранён."
	case rt.via == "vpn":
		out.Verdict = "Узел не отвечает через " + rt.label + ": на стороне клиента не подключён VPN (роутер или VPN-сервер), либо выключен сам узел."
		if agentOnline != "" {
			out.Verdict += " Агент клиента на связи — офис работает, проблема в VPN-туннеле."
		}
		out.Advice = strings.TrimSpace("Проверьте VPN-подключение на роутере клиента. " + contact)
	case sameISP >= 1 && agentOnline == "":
		out.Verdict = fmt.Sprintf("Похоже на сбой у провайдера «%s»: в это же время недоступен%s %s — у них тот же провайдер.", isp, map[bool]string{true: "ы", false: ""}[sameISP > 1], trimRunes(strings.Join(ispNames, ", "), 120))
		out.Advice = strings.TrimSpace(ispCall + " " + contact)
	case len(snap.others) >= 2 && agentOnline == "":
		out.Verdict = fmt.Sprintf("Одновременно недоступны %d клиентов — вероятна проблема у вашего провайдера или на магистрали, а не у клиента.", len(snap.others)+1)
		out.Advice = "Проверьте маршрут: где он обрывается, там и проблема."
	case agentOnline != "" && isRouter:
		out.Verdict = "В офисе есть интернет (агент на связи), не отвечает только внешний адрес " + target + ": сменился внешний IP, роутер перестал отвечать на ping извне или отключён проброс портов."
		if dnsSplit {
			out.Verdict += " DNS отдаёт разные адреса — возможно, IP сменился недавно."
		}
		out.Advice = "Сравните внешний IP в карточке клиента с текущим (его видно в отчёте агента), проверьте правила брандмауэра роутера."
	case agentOnline != "":
		out.Verdict = "В офисе есть интернет (агент на связи), но этот узел недоступен снаружи: он выключен, завис или не работает проброс порта."
		out.Advice = contact
	case agentLost != "" && agentLostAt.Sub(snap.since) < 10*time.Minute:
		out.Verdict = "Пропала связь со всем офисом: агент клиента тоже не на связи. Скорее всего, отключение электричества или интернета у клиента."
		out.Advice = strings.TrimSpace(contact + " " + ispCall)
	case lastHop != nil && sameNet(lastHop.Addr, target, 24):
		out.Verdict = fmt.Sprintf("Маршрут доходит до оборудования провайдера рядом с узлом (%s), но сам узел не отвечает: нет питания, роутер завис или отключён канал у клиента.", lastHop.Addr)
		out.Advice = strings.TrimSpace(contact + " " + ispCall)
	case lastHop != nil && lastHop.N <= 2 && len(out.Hops) > 3:
		out.Verdict = fmt.Sprintf("Маршрут обрывается рядом с вами — после перехода %d (%s). Проверьте свой роутер и провайдера.", lastHop.N, hopText(*lastHop))
	case lastHop != nil:
		out.Verdict = fmt.Sprintf("Узел не отвечает, маршрут обрывается после перехода %d (%s) — проблема у клиента или его провайдера.", lastHop.N, hopText(*lastHop))
		out.Advice = strings.TrimSpace(contact + " " + ispCall)
	default:
		out.Verdict = "Узел не отвечает."
		out.Advice = strings.TrimSpace(contact + " " + ispCall)
	}
	return out
}

// traceMu: one traceroute at a time — routers rate-limit "TTL exceeded"
// answers, and parallel traces during a mass outage would all go blind.
var traceMu sync.Mutex

// traceroute sends ICMP probes with increasing TTL (in small parallel
// batches) until the destination answers or 20 hops are tried.
func traceroute(ctx context.Context, n diagRunner, ip, src net.IP) []DiagHop {
	traceMu.Lock()
	defer traceMu.Unlock()
	const maxHops, batch = 20, 4
	var hops []DiagHop
	for start := 1; start <= maxHops; start += batch {
		part := make([]DiagHop, 0, batch)
		var mu sync.Mutex
		var wg sync.WaitGroup
		for ttl := start; ttl < start+batch && ttl <= maxHops; ttl++ {
			wg.Add(1)
			go func(ttl int) {
				defer wg.Done()
				hop := DiagHop{N: ttl}
				for try := 0; try < 2 && hop.Addr == ""; try++ {
					addr, rtt, reached, _ := n.pingTTL(ip, src, ttl, 1200*time.Millisecond)
					if addr != nil {
						hop.Addr, hop.Ms, hop.Dest = addr.String(), float64(rtt)/float64(time.Millisecond), reached || addr.Equal(ip)
					}
				}
				mu.Lock()
				part = append(part, hop)
				mu.Unlock()
			}(ttl)
		}
		wg.Wait()
		sort.Slice(part, func(i, j int) bool { return part[i].N < part[j].N })
		done := false
		for _, hp := range part {
			hops = append(hops, hp)
			if hp.Dest {
				done = true
				break
			}
		}
		if done || ctx.Err() != nil {
			break
		}
		// stop early after 6 silent hops in a row
		silent := 0
		for i := len(hops) - 1; i >= 0 && hops[i].Addr == ""; i-- {
			silent++
		}
		if silent >= 6 {
			break
		}
	}
	// keep at most two trailing silent hops
	last := -1
	for i, hp := range hops {
		if hp.Addr != "" {
			last = i
		}
	}
	if last+3 < len(hops) {
		hops = hops[:last+3]
	}
	// reverse DNS names of the hops (in parallel, short timeout)
	var wg sync.WaitGroup
	for i := range hops {
		if hops[i].Addr == "" {
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c2, cl := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer cl()
			hops[i].Name = n.rdns(c2, hops[i].Addr)
		}(i)
	}
	wg.Wait()
	return hops
}

func sameNet(a, b string, bits int) bool {
	ia, ib := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if ia == nil || ib == nil {
		return false
	}
	m := net.CIDRMask(bits, 32)
	return ia.Mask(m).Equal(ib.Mask(m))
}

func hopText(h DiagHop) string {
	if h.Name != "" {
		return h.Addr + " " + h.Name
	}
	return h.Addr
}

func msText(d time.Duration) string {
	ms := float64(d) / float64(time.Millisecond)
	if ms < 1 {
		return "<1 мс"
	}
	return fmt.Sprintf("%.0f мс", ms)
}

func nz(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

func portName(p int) string {
	switch p {
	case 3389:
		return " (RDP)"
	case 8291:
		return " (Winbox)"
	case 1541, 1540, 1560:
		return " (1С)"
	case 1433:
		return " (MS SQL)"
	case 5432:
		return " (PostgreSQL)"
	case 80:
		return " (HTTP)"
	case 443:
		return " (HTTPS)"
	case 22:
		return " (SSH)"
	case 25, 587, 465:
		return " (почта)"
	case 445:
		return " (SMB)"
	}
	return ""
}

func diagIcon(st string) string {
	switch st {
	case "ok":
		return "✅"
	case "fail":
		return "❌"
	case "warn":
		return "⚠️"
	}
	return "ℹ️"
}

func diagTelegramText(title string, d *Diag) string {
	var b strings.Builder
	fmt.Fprintf(&b, "🔎 <b>Диагностика:</b> %s\n<b>Вывод:</b> %s", html.EscapeString(title), html.EscapeString(d.Verdict))
	if d.Advice != "" {
		fmt.Fprintf(&b, "\n<b>Что делать:</b> %s", html.EscapeString(d.Advice))
	}
	for _, s := range d.Steps {
		fmt.Fprintf(&b, "\n%s %s — %s", diagIcon(s.Status), html.EscapeString(s.Name), html.EscapeString(trimRunes(s.Detail, 200)))
	}
	if len(d.Hops) > 0 {
		var hs []string
		for _, h := range d.Hops {
			if h.Addr == "" {
				hs = append(hs, "*")
			} else {
				hs = append(hs, h.Addr)
			}
		}
		fmt.Fprintf(&b, "\n<code>%s</code>", html.EscapeString(strings.Join(hs, " → ")))
	}
	return b.String()
}
