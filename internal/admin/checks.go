package admin

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// CheckResult is the outcome of a single probe.
type CheckResult struct {
	Name  string  `json:"name"`
	OK    bool    `json:"ok"`
	Ms    float64 `json:"ms"`
	Error string  `json:"error,omitempty"`
}

// VPNState is the list of VPN adapters of this computer for the UI.
type VPNState struct {
	Adapters []vpn.Adapter `json:"adapters"` // all active adapters, VPN first
	Kinds    []vpn.Kind    `json:"kinds"`
}

func vpnState() VPNState {
	ads := vpn.All()
	if ads == nil {
		ads = []vpn.Adapter{}
	}
	return VPNState{Adapters: ads, Kinds: vpn.Kinds}
}

type route struct {
	via   string // direct | vpn
	label string // "напрямую", "WireGuard (office)"
	addr  string
	src   net.IP
}

// hostRoutes lists the ways to reach a host: direct and/or through a VPN.
func hostRoutes(h *Host) ([]route, error) {
	var rs []route
	direct := strings.TrimSpace(h.Address)
	vip := strings.TrimSpace(h.VPNIP)
	addVPN := func() error {
		if vip == "" {
			return errors.New("не указан IP узла в сети " + vpn.Title(h.VPN))
		}
		ad, err := vpn.Find(h.VPN, h.VPNAdapter, net.ParseIP(vip))
		if err != nil {
			return err
		}
		rs = append(rs, route{"vpn", ad.Label(), vip, net.ParseIP(ad.IP)})
		return nil
	}
	switch h.Conn {
	case "vpn", "radmin":
		if err := addVPN(); err != nil {
			return nil, err
		}
	case "auto":
		if direct != "" {
			rs = append(rs, route{"direct", "напрямую", direct, nil})
		}
		if vip != "" {
			if err := addVPN(); err != nil && len(rs) == 0 {
				return nil, err
			}
		} else if len(rs) == 0 {
			return nil, errors.New("не указан адрес")
		}
	default:
		if direct == "" {
			return nil, errors.New("не указан адрес")
		}
		rs = append(rs, route{"direct", "напрямую", direct, nil})
	}
	return rs, nil
}

// vpnAlertKey identifies the "VPN not connected" alert of a host's VPN.
func vpnAlertKey(h *Host) string {
	k := "vpn:local:" + h.VPN
	if h.VPNAdapter != "" {
		k += ":" + strings.ToLower(h.VPNAdapter)
	}
	return k
}

func resolve4(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("DNS: %v", err)
	}
	for _, ip := range ips {
		if ip.IP.To4() != nil {
			return ip.IP, nil
		}
	}
	return nil, errors.New("DNS: нет IPv4 адреса")
}

func parsePorts(s string) []int {
	var out []int
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil && n > 0 && n < 65536 {
			out = append(out, n)
		}
	}
	return out
}

func probePing(ip, src net.IP, timeout time.Duration) CheckResult {
	r := CheckResult{Name: "ping"}
	var lastErr error
	for i := 0; i < 2; i++ {
		d, err := winapi.Ping(ip, src, timeout)
		if err == nil {
			r.OK, r.Ms = true, float64(d.Microseconds())/1000
			return r
		}
		lastErr = err
	}
	r.Error = lastErr.Error()
	return r
}

func dialer(src net.IP, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if src != nil {
		d.LocalAddr = &net.TCPAddr{IP: src}
	}
	return d
}

func probeTCP(ctx context.Context, addr string, port int, src net.IP, timeout time.Duration) CheckResult {
	r := CheckResult{Name: "tcp/" + strconv.Itoa(port)}
	start := time.Now()
	c, err := dialer(src, timeout).DialContext(ctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		r.Error = simplifyNetErr(err)
		return r
	}
	c.Close()
	r.OK, r.Ms = true, float64(time.Since(start).Microseconds())/1000
	return r
}

func probeHTTP(ctx context.Context, rawURL, addr string, src net.IP, timeout time.Duration) CheckResult {
	r := CheckResult{Name: "http"}
	u := strings.ReplaceAll(rawURL, "{host}", addr)
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	d := dialer(src, timeout)
	tr := &http.Transport{
		DialContext:     d.DialContext,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // routers often use self-signed certs
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: timeout * 2, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	req.Header.Set("User-Agent", "NetMonitor")
	start := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		r.Error = simplifyNetErr(err)
		return r
	}
	resp.Body.Close()
	r.Ms = float64(time.Since(start).Microseconds()) / 1000
	if resp.StatusCode >= 500 {
		r.Error = "HTTP " + strconv.Itoa(resp.StatusCode)
		return r
	}
	r.OK = true
	return r
}

func simplifyNetErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded"):
		return "превышено время ожидания"
	case strings.Contains(s, "refused") || strings.Contains(s, "actively refused"):
		return "соединение отклонено"
	case strings.Contains(s, "unreachable"):
		return "сеть недоступна"
	case strings.Contains(s, "no such host"):
		return "имя не найдено (DNS)"
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// checkResult is the aggregated outcome of a host check.
type checkResult struct {
	ok      bool
	via     string
	ms      float64
	checks  []CheckResult
	err     string
	vpnDown *vpn.ErrDown // failed because the VPN of this computer is not connected
	label   string       // route of the successful check: "напрямую", "WireGuard (office)"
}

// checkHost runs all configured probes, trying each available route.
func checkHost(ctx context.Context, h *Host, defTimeoutMs int) checkResult {
	timeout := time.Duration(h.Timeout) * time.Millisecond
	if h.Timeout <= 0 {
		timeout = time.Duration(defTimeoutMs) * time.Millisecond
	}
	routes, err := hostRoutes(h)
	if err != nil {
		d, _ := vpn.IsDown(err)
		return checkResult{err: err.Error(), vpnDown: d}
	}
	ports := parsePorts(h.TCPPorts)
	usePing := h.Ping || (len(ports) == 0 && strings.TrimSpace(h.HTTPURL) == "")
	var lastErrs []string
	var lastChecks []CheckResult
	for _, rt := range routes {
		var checks []CheckResult
		ip, err := resolve4(ctx, rt.addr)
		if err != nil {
			lastErrs = append(lastErrs, rt.label+": "+err.Error())
			continue
		}
		addr := ip.String()
		var wg sync.WaitGroup
		var mu sync.Mutex
		add := func(c CheckResult) { mu.Lock(); checks = append(checks, c); mu.Unlock() }
		if usePing {
			wg.Add(1)
			go func() { defer wg.Done(); add(probePing(ip, rt.src, timeout)) }()
		}
		for _, p := range ports {
			wg.Add(1)
			go func(p int) { defer wg.Done(); add(probeTCP(ctx, addr, p, rt.src, timeout)) }(p)
		}
		if u := strings.TrimSpace(h.HTTPURL); u != "" {
			wg.Add(1)
			go func() { defer wg.Done(); add(probeHTTP(ctx, u, addr, rt.src, timeout)) }()
		}
		wg.Wait()
		sortChecks(checks)
		ok := true
		var ms float64
		var errs []string
		for _, c := range checks {
			if !c.OK {
				ok = false
				errs = append(errs, c.Name+": "+c.Error)
			} else if ms == 0 || c.Name == "ping" {
				ms = c.Ms
			}
		}
		if ok {
			return checkResult{ok: true, via: rt.via, label: rt.label, ms: ms, checks: checks}
		}
		lastChecks = checks
		lastErrs = append(lastErrs, rt.label+" ("+rt.addr+"): "+strings.Join(errs, "; "))
	}
	return checkResult{checks: lastChecks, err: strings.Join(lastErrs, " | ")}
}

func sortChecks(c []CheckResult) {
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && c[j].Name < c[j-1].Name; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
}
