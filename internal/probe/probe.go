// Package probe contains the availability checks (ping, TCP, HTTP) shared by
// Zentrix CSL and its agent: the administrator checks hosts directly or
// through a VPN, the agent checks devices of the client's local network.
// The package must stay compatible with Go 1.20 (legacy agent build).
package probe

import (
	"bytes"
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

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Result is the outcome of a single probe.
type Result = report.Check

// Resolve4 returns the IPv4 address of a host name or literal.
func Resolve4(ctx context.Context, host string) (net.IP, error) {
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

// ParsePorts parses "3389, 80;8291" into a list of ports.
func ParsePorts(s string) []int {
	var out []int
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil && n > 0 && n < 65536 {
			out = append(out, n)
		}
	}
	return out
}

// Ping sends ICMP echo (two attempts) from src (nil = any interface).
func Ping(ip, src net.IP, timeout time.Duration) Result {
	r := Result{Name: "ping"}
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

// TCP checks that a TCP port accepts connections.
func TCP(ctx context.Context, addr string, port int, src net.IP, timeout time.Duration) Result {
	r := Result{Name: "tcp/" + strconv.Itoa(port)}
	start := time.Now()
	c, err := dialer(src, timeout).DialContext(ctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		r.Error = SimplifyErr(err)
		return r
	}
	c.Close()
	r.OK, r.Ms = true, float64(time.Since(start).Microseconds())/1000
	return r
}

// HTTP requests a URL ({host} is replaced with addr); 5xx is a failure.
func HTTP(ctx context.Context, rawURL, addr string, src net.IP, timeout time.Duration) Result {
	r := Result{Name: "http"}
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
	req.Header.Set("User-Agent", "Zentrix CSL")
	start := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		r.Error = SimplifyErr(err)
		return r
	}
	resp.Body.Close()
	r.Ms = float64(time.Since(start).Microseconds()) / 1000
	if resp.StatusCode >= 500 {
		r.Error = "HTTP " + strconv.Itoa(resp.StatusCode)
		return r
	}
	r.OK = true
	// Срок TLS-сертификата (1.0.252): даже с InsecureSkipVerify (самоподписанные
	// сертификаты роутеров) handshake отдаёт цепочку — срок листа виден. Панель
	// предупреждает об истечении заранее; самоподписанные не тревожим — их срок
	// не привязан к CA и истечение для владельца обычно не новость.
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		leaf := resp.TLS.PeerCertificates[0]
		if !bytes.Equal(leaf.RawSubject, leaf.RawIssuer) {
			d := int(time.Until(leaf.NotAfter) / (24 * time.Hour))
			r.CertDays = &d
		}
	}
	return r
}

// SimplifyErr turns network errors into short Russian messages.
func SimplifyErr(err error) string {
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

// Target describes what to check on one address.
type Target struct {
	Address string        // resolved IPv4 address
	Ping    bool          // ICMP (also used when nothing else is configured)
	Ports   []int         // TCP ports
	HTTPURL string        // HTTP check, {host} = Address
	Src     net.IP        // source address (VPN adapter), nil = any
	Timeout time.Duration // per probe
}

// Run executes all probes of a target in parallel. ms is the ping time (or
// the first successful probe), errs the failures as "name: error".
func Run(ctx context.Context, t Target) (checks []Result, ok bool, ms float64, errs []string) {
	ip := net.ParseIP(t.Address)
	// «Ping» выключен — значит, не пинговать, даже если других проверок нет
	// (раньше пинг подменялся принудительно: узлы, где ICMP закрыт, падали с
	// «превышен интервал ожидания», хотя пинг был выключен; узел без единой
	// проверки считается доступным — подсказка в редакторе узла).
	usePing := t.Ping
	var wg sync.WaitGroup
	var mu sync.Mutex
	add := func(c Result) { mu.Lock(); checks = append(checks, c); mu.Unlock() }
	if usePing {
		wg.Add(1)
		go func() { defer wg.Done(); add(Ping(ip, t.Src, t.Timeout)) }()
	}
	for _, p := range t.Ports {
		wg.Add(1)
		go func(p int) { defer wg.Done(); add(TCP(ctx, t.Address, p, t.Src, t.Timeout)) }(p)
	}
	if u := strings.TrimSpace(t.HTTPURL); u != "" {
		wg.Add(1)
		go func() { defer wg.Done(); add(HTTP(ctx, u, t.Address, t.Src, t.Timeout)) }()
	}
	wg.Wait()
	Sort(checks)
	ok = true
	for _, c := range checks {
		if !c.OK {
			ok = false
			errs = append(errs, c.Name+": "+c.Error)
		} else if ms == 0 || c.Name == "ping" {
			ms = c.Ms
		}
	}
	return checks, ok, ms, errs
}

// Sort orders results by name (stable insertion sort, few elements).
func Sort(c []Result) {
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && c[j].Name < c[j-1].Name; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
}
