package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"log"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/devmon"
	"github.com/zigorminsk-debug/dashboard-client/internal/hw"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// maxScanHosts limits the size of a scanned network: larger networks are
// scanned only around the agent's own address (its /24).
const maxScanHosts = 1024

// LocalNets returns the IPv4 networks of the server's physical adapters
// (VPN tunnels, loopback and link-local addresses are skipped).
func LocalNets() []*net.IPNet {
	skip := map[string]bool{}
	for _, a := range vpn.All() {
		if a.Kind != "" {
			skip[a.Name] = true
		}
	}
	ifs, _ := net.Interfaces()
	var out []*net.IPNet
	seen := map[string]bool{}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || skip[ifc.Name] {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			ipn, ok := ad.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || ipn.IP.IsLinkLocalUnicast() || ipn.IP.IsLoopback() {
				continue
			}
			n := scanNet(ipn)
			if n != nil && !seen[n.String()] {
				seen[n.String()] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// scanNet returns the network to scan for an interface address.
func scanNet(ipn *net.IPNet) *net.IPNet {
	ones, bits := ipn.Mask.Size()
	if bits != 32 || ones >= 31 {
		return nil
	}
	if 1<<(32-ones) > maxScanHosts {
		ones = 24
	}
	m := net.CIDRMask(ones, 32)
	return &net.IPNet{IP: ipn.IP.To4().Mask(m), Mask: m}
}

// hostsOf lists the usable addresses of a network (without network and
// broadcast addresses).
func hostsOf(n *net.IPNet) []net.IP {
	ones, _ := n.Mask.Size()
	size := 1 << (32 - ones)
	base := binary.BigEndian.Uint32(n.IP.To4())
	var out []net.IP
	for i := 1; i < size-1; i++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, base+uint32(i))
		out = append(out, ip)
	}
	return out
}

// pingFunc is replaced in tests.
var pingFunc = winapi.Ping

// ScanLAN finds the devices of the given networks: ping sweep, then the ARP
// table (devices that block ping still answer ARP), names from DNS/NetBIOS
// and the manufacturer by MAC prefix.
func ScanLAN(ctx context.Context, nets []*net.IPNet) []report.LanDevice {
	own := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				own[ipn.IP.String()] = true
			}
		}
	}
	inNets := func(ip net.IP) bool {
		for _, n := range nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	found := map[string]*report.LanDevice{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for _, n := range nets {
		for _, ip := range hostsOf(n) {
			if own[ip.String()] {
				continue
			}
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(ip net.IP) {
				defer func() { <-sem; wg.Done() }()
				if d, err := pingFunc(ip, nil, 700*time.Millisecond); err == nil {
					ms := float64(d.Microseconds()) / 1000
					if ms <= 0 {
						ms = 0.1
					}
					mu.Lock()
					found[ip.String()] = &report.LanDevice{IP: ip.String(), Ms: ms}
					mu.Unlock()
				}
			}(ip)
		}
	}
	wg.Wait()
	if arp, err := winapi.ArpTable(); err == nil {
		for _, e := range arp {
			ip := e.IP.To4()
			if ip == nil || !inNets(ip) || own[ip.String()] || !usableMAC(e.MAC) {
				continue
			}
			d := found[ip.String()]
			if d == nil {
				d = &report.LanDevice{IP: ip.String()}
				found[ip.String()] = d
			}
			d.MAC = strings.ToUpper(e.MAC.String())
			d.Vendor = Vendor(e.MAC)
		}
	}
	list := make([]*report.LanDevice, 0, len(found))
	for _, d := range found {
		list = append(list, d)
	}
	sem = make(chan struct{}, 32)
	for _, d := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func(d *report.LanDevice) {
			defer func() { <-sem; wg.Done() }()
			d.Name = lookupName(ctx, d.IP)
			d.Zabbix = zabbixOpen(d.IP)
			d.SMB = smbOpen(d.IP)
			d.SSH = sshOpen(d.IP)
			if f := discoverHW(ctx, d.IP); f != nil {
				d.HW, d.HWProduct = f.Kind, f.Product
			} else if k, prod := identifySNMP(ctx, d.IP); k != "" {
				d.SNMP, d.SNMPProduct = k, prod
			}
		}(d)
	}
	wg.Wait()
	out := make([]report.LanDevice, 0, len(list))
	for _, d := range list {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		return binary.BigEndian.Uint32(net.ParseIP(out[i].IP).To4()) < binary.BigEndian.Uint32(net.ParseIP(out[j].IP).To4())
	})
	return out
}

func usableMAC(m net.HardwareAddr) bool {
	if len(m) != 6 {
		return false
	}
	if bytes.Equal(m, net.HardwareAddr{0, 0, 0, 0, 0, 0}) || bytes.Equal(m, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
		return false
	}
	return m[0]&1 == 0 // not multicast
}

// discoverHW finds ESXi hosts and iDRAC / iLO in the network (no login is
// sent); a variable for the tests.
var discoverHW = hw.Discover

// identifySNMP finds UPSes and printers answering SNMP with the community
// «public» (one UDP request; silent devices cost 0.8 s); a variable for the
// tests.
var identifySNMP = func(ctx context.Context, ip string) (string, string) {
	return devmon.Identify(ctx, ip, 800*time.Millisecond)
}

// zabbixOpen reports whether a Zabbix agent may listen on the address.
func zabbixOpen(ip string) bool {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, "10050"), 700*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// smbOpen reports whether Windows file sharing (TCP 445) answers: a Windows
// computer or a NAS — remote installation of the agent needs it. A variable
// for the tests.
var smbOpen = func(ip string) bool {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, "445"), 700*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// sshOpen reports whether a real SSH server (TCP 22) answers: a Linux server
// — the agent installs on it over SSH (1.0.197). Качество: SSH-сервер сам
// говорит первым — баннер «SSH-x.y-…»; если подключение приняли, а баннера
// нет (файрвол/прокси/другая служба), это не SSH — раньше такие устройства
// получали значок SSH и Windows-установку вместо Linux-установки. A variable
// for the tests.
var sshOpen = func(ip string) bool {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, "22"), 1500*time.Millisecond)
	if err != nil {
		return false
	}
	defer c.Close()
	return sshBanner(c)
}

// sshBanner — сервер SSH сам присылает баннер «SSH-x.y-…» сразу после
// подключения; читаем начало приветствия.
func sshBanner(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	var buf [32]byte
	n, err := c.Read(buf[:])
	if err != nil && n < 4 {
		return false
	}
	return n >= 4 && string(buf[:4]) == "SSH-"
}

// lookupName returns the DNS (PTR) or NetBIOS name of an address.
func lookupName(ctx context.Context, ip string) string {
	c, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	names, _ := net.DefaultResolver.LookupAddr(c, ip)
	cancel()
	for _, n := range names {
		n = strings.TrimSuffix(n, ".")
		if n != "" {
			return n
		}
	}
	return netbiosName(ip, 800*time.Millisecond)
}

// netbiosName asks a Windows computer (or NAS/printer) for its NetBIOS name
// with a node status request (UDP 137).
func netbiosName(ip string, timeout time.Duration) string {
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(ip, "137"), timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	id := uint16(rand.Intn(65535))
	q := make([]byte, 0, 50)
	q = append(q, byte(id>>8), byte(id), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	q = append(q, 0x20)
	name := append([]byte{'*'}, make([]byte, 15)...)
	for _, b := range name {
		q = append(q, 'A'+b>>4, 'A'+b&0x0f)
	}
	q = append(q, 0, 0, 0x21, 0, 1) // NBSTAT, IN
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(q); err != nil {
		return ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	return parseNBStat(buf[:n], id)
}

// parseNBStat extracts the unique workstation name from a node status reply.
func parseNBStat(b []byte, id uint16) string {
	if len(b) < 57 || binary.BigEndian.Uint16(b) != id {
		return ""
	}
	off := 12
	switch {
	case b[off] == 0x20:
		off += 34
	case b[off]&0xc0 == 0xc0:
		off += 2
	default:
		return ""
	}
	off += 10 // type, class, ttl, rdlength
	if off >= len(b) {
		return ""
	}
	count := int(b[off])
	off++
	for i := 0; i < count && off+18 <= len(b); i++ {
		e := b[off : off+18]
		off += 18
		flags := binary.BigEndian.Uint16(e[16:])
		if e[15] == 0x00 && flags&0x8000 == 0 { // workstation, unique
			return strings.TrimSpace(string(bytes.TrimRight(e[:15], "\x00 ")))
		}
	}
	return ""
}

// Scanner periodically scans the local network.
type Scanner struct {
	mu       sync.Mutex
	every    time.Duration
	last     time.Time
	devices  []report.LanDevice
	nets     []string
	pending  bool // a finished scan not yet delivered
	running  bool
	Wake     chan struct{}
	// ScanNow: «📡 Сканировать сеть» (кнопка панели) — скан по требованию,
	// работает и при выключенном авто-сканировании. Wake — сигнал «скан
	// готов, отдай в отчёте», его слушает цикл отчётов, не Loop.
	ScanNow  chan struct{}
	scanFunc func(ctx context.Context, nets []*net.IPNet) []report.LanDevice
}

// NewScanner creates a scanner that does nothing until SetEvery.
func NewScanner() *Scanner {
	return &Scanner{Wake: make(chan struct{}, 1), ScanNow: make(chan struct{}, 1), scanFunc: ScanLAN}
}

// SetEvery sets the scan period (0 disables scanning).
func (s *Scanner) SetEvery(min int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if min > 0 && min < 10 {
		min = 10
	}
	s.every = time.Duration(min) * time.Minute
}

// Loop starts scans when they are due (by period or «Сканировать сеть»).
func (s *Scanner) Loop(stop <-chan struct{}) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-s.ScanNow:
			s.mu.Lock()
			due := !s.running
			if due {
				s.running = true
			}
			s.mu.Unlock()
			if due {
				log.Printf("Сканирование сети: запуск по требованию (кнопка панели)")
				s.run()
			}
			continue
		case <-t.C:
		}
		s.mu.Lock()
		due := s.every > 0 && !s.running && time.Since(s.last) >= s.every
		if due {
			s.running = true
		}
		s.mu.Unlock()
		if due {
			s.run()
		}
	}
}

func (s *Scanner) run() {
	nets := LocalNets()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	devs := s.scanFunc(ctx, nets)
	cancel()
	var names []string
	for _, n := range nets {
		names = append(names, n.String())
	}
	if len(nets) == 0 {
		log.Printf("Сканирование сети: не найдено подходящих сетей (только VPN или адаптеры без IPv4)")
	} else {
		log.Printf("Сканирование сети %s: найдено устройств %d", strings.Join(names, ", "), len(devs))
	}
	s.mu.Lock()
	s.devices, s.nets, s.last, s.pending, s.running = devs, names, time.Now().UTC(), true, false
	s.mu.Unlock()
	select {
	case s.Wake <- struct{}{}:
	default:
	}
}

// Attach adds a finished, undelivered scan to the report.
func (s *Scanner) Attach(r *report.Report) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.pending {
		return
	}
	r.LanDevices, r.LanNets, r.LanScanAt = s.devices, s.nets, s.last
	if r.LanDevices == nil {
		r.LanDevices = []report.LanDevice{}
	}
}

// Delivered marks the attached scan as received by Zentrix CSL.
func (s *Scanner) Delivered(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last.Equal(at) {
		s.pending = false
	}
}
