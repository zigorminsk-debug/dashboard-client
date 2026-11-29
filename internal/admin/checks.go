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

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// CheckResult is the outcome of a single probe.
type CheckResult struct {
	Name  string  `json:"name"`
	OK    bool    `json:"ok"`
	Ms    float64 `json:"ms"`
	Error string  `json:"error,omitempty"`
}

// RadminInfo describes the local Radmin VPN adapter.
type RadminInfo struct {
	Present bool   `json:"present"`
	Name    string `json:"name,omitempty"`
	IP      string `json:"ip,omitempty"`
}

var (
	radminMu    sync.Mutex
	radminCache RadminInfo
	radminAt    time.Time
)

// DetectRadmin finds the Radmin VPN adapter of this computer. Radmin VPN
// assigns addresses from 26.0.0.0/8 to its virtual adapter "Radmin VPN".
func DetectRadmin() RadminInfo {
	radminMu.Lock()
	defer radminMu.Unlock()
	if time.Since(radminAt) < 10*time.Second {
		return radminCache
	}
	info := RadminInfo{}
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		byName := strings.Contains(strings.ToLower(ifc.Name), "radmin")
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			ip4 := ipn.IP.To4()
			if byName || ip4[0] == 26 {
				info = RadminInfo{Present: true, Name: ifc.Name, IP: ip4.String()}
				break
			}
		}
		if info.Present && byName {
			break
		}
	}
	radminCache, radminAt = info, time.Now()
	return info
}

type route struct {
	via  string // direct | radmin
	addr string
	src  net.IP
}

var errRadminDown = errors.New("Radmin VPN на этом компьютере не подключён")

func hostRoutes(h *Host) ([]route, error) {
	var rs []route
	direct := strings.TrimSpace(h.Address)
	rad := strings.TrimSpace(h.RadminIP)
	addRadmin := func() error {
		if rad == "" {
			return errors.New("не указан Radmin VPN IP")
		}
		ri := DetectRadmin()
		if !ri.Present {
			return errRadminDown
		}
		rs = append(rs, route{"radmin", rad, net.ParseIP(ri.IP)})
		return nil
	}
	switch h.Conn {
	case "radmin":
		if err := addRadmin(); err != nil {
			return nil, err
		}
	case "auto":
		if direct != "" {
			rs = append(rs, route{"direct", direct, nil})
		}
		if err := addRadmin(); err != nil && len(rs) == 0 {
			return nil, err
		}
	default:
		if direct == "" {
			return nil, errors.New("не указан адрес")
		}
		rs = append(rs, route{"direct", direct, nil})
	}
	return rs, nil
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
	ok     bool
	via    string
	ms     float64
	checks []CheckResult
	err    string
	radmin bool // failed because local Radmin VPN is down
}

// checkHost runs all configured probes, trying each available route.
func checkHost(ctx context.Context, h *Host, defTimeoutMs int) checkResult {
	timeout := time.Duration(h.Timeout) * time.Millisecond
	if h.Timeout <= 0 {
		timeout = time.Duration(defTimeoutMs) * time.Millisecond
	}
	routes, err := hostRoutes(h)
	if err != nil {
		return checkResult{err: err.Error(), radmin: errors.Is(err, errRadminDown)}
	}
	ports := parsePorts(h.TCPPorts)
	usePing := h.Ping || (len(ports) == 0 && strings.TrimSpace(h.HTTPURL) == "")
	var lastErrs []string
	var lastChecks []CheckResult
	for _, rt := range routes {
		var checks []CheckResult
		ip, err := resolve4(ctx, rt.addr)
		if err != nil {
			lastErrs = append(lastErrs, viaName(rt.via)+": "+err.Error())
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
			return checkResult{ok: true, via: rt.via, ms: ms, checks: checks}
		}
		lastChecks = checks
		lastErrs = append(lastErrs, viaName(rt.via)+" ("+rt.addr+"): "+strings.Join(errs, "; "))
	}
	return checkResult{checks: lastChecks, err: strings.Join(lastErrs, " | ")}
}

func viaName(v string) string {
	if v == "radmin" {
		return "Radmin VPN"
	}
	return "напрямую"
}

func sortChecks(c []CheckResult) {
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && c[j].Name < c[j-1].Name; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
}
