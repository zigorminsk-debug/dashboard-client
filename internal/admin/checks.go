package admin

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/probe"
	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
)

// CheckResult is the outcome of a single probe.
type CheckResult = probe.Result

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

func resolve4(ctx context.Context, host string) (net.IP, error) { return probe.Resolve4(ctx, host) }
func parsePorts(s string) []int                                 { return probe.ParsePorts(s) }
func simplifyNetErr(err error) string                           { return probe.SimplifyErr(err) }
func probeTCP(ctx context.Context, addr string, port int, src net.IP, timeout time.Duration) CheckResult {
	return probe.TCP(ctx, addr, port, src, timeout)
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
	usePing := h.Ping // пинг выключен — не подменять принудительным (см. probe.Run)
	var lastErrs []string
	var lastChecks []CheckResult
	for _, rt := range routes {
		var checks []CheckResult
		ip, err := resolve4(ctx, rt.addr)
		if err != nil {
			lastErrs = append(lastErrs, rt.label+": "+err.Error())
			continue
		}
		checks, ok, ms, errs := probe.Run(ctx, probe.Target{Address: ip.String(), Ping: usePing, Ports: ports,
			HTTPURL: h.HTTPURL, Src: rt.src, Timeout: timeout})
		if ok {
			return checkResult{ok: true, via: rt.via, label: rt.label, ms: ms, checks: checks}
		}
		lastChecks = checks
		lastErrs = append(lastErrs, rt.label+" ("+rt.addr+"): "+strings.Join(errs, "; "))
	}
	return checkResult{checks: lastChecks, err: strings.Join(lastErrs, " | ")}
}

func sortChecks(c []CheckResult) { probe.Sort(c) }
