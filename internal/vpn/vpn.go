// Package vpn finds VPN adapters of this computer (Radmin VPN, WireGuard,
// OpenVPN, ZeroTier, Tailscale, Kerio, Ideco, built-in Windows VPN
// connections and others) so that checks can be sent through them.
// It is shared by the admin application and the agent (Go 1.20 compatible).
package vpn

import (
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Kind is a VPN product.
type Kind struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Hint  string `json:"hint,omitempty"` // shown in the host editor
	// keywords looked up in the adapter name and description (lower case)
	words []string
}

// Kinds lists the supported VPN products in the order they are checked.
// More specific products go first: Tailscale and NetBird also use the
// Wintun driver, Kerio and Ideco may use generic TAP drivers.
var Kinds = []Kind{
	{ID: "radmin", Title: "Radmin VPN", Hint: "IP в сети Radmin VPN, 26.x.x.x", words: []string{"radmin"}},
	{ID: "kerio", Title: "Kerio Control VPN", Hint: "IP узла в сети за Kerio Control", words: []string{"kerio"}},
	{ID: "ideco", Title: "Ideco VPN", Hint: "IP узла в сети за Ideco UTM/NGFW", words: []string{"ideco"}},
	{ID: "tailscale", Title: "Tailscale", Hint: "IP в сети Tailscale, 100.x.x.x", words: []string{"tailscale"}},
	{ID: "zerotier", Title: "ZeroTier", Hint: "IP в сети ZeroTier", words: []string{"zerotier", "zt"}},
	{ID: "netbird", Title: "NetBird", words: []string{"netbird", "wt0"}},
	{ID: "hamachi", Title: "LogMeIn Hamachi", Hint: "IP в сети Hamachi, 25.x.x.x", words: []string{"hamachi"}},
	{ID: "softether", Title: "SoftEther VPN", words: []string{"softether", "vpn client adapter", "vpn - vpn"}},
	{ID: "forticlient", Title: "FortiClient", words: []string{"fortinet", "forticlient", "fortissl"}},
	{ID: "anyconnect", Title: "Cisco AnyConnect / Secure Client", words: []string{"anyconnect", "cisco"}},
	{ID: "globalprotect", Title: "GlobalProtect", words: []string{"palo alto", "pangp", "globalprotect"}},
	{ID: "checkpoint", Title: "Check Point VPN", words: []string{"check point", "checkpoint"}},
	{ID: "openconnect", Title: "OpenConnect", words: []string{"openconnect"}},
	{ID: "wireguard", Title: "WireGuard", Hint: "IP узла в туннеле WireGuard (из AllowedIPs)", words: []string{"wireguard", "wg"}},
	{ID: "openvpn", Title: "OpenVPN", Hint: "IP узла в сети OpenVPN", words: []string{"openvpn", "tap-windows", "tap0901", "ovpn", "data channel offload", "tap", "tun"}},
	{ID: "ras", Title: "VPN-подключение Windows (L2TP, PPTP, SSTP, IKEv2)", Hint: "IP узла в сети, куда ведёт VPN-подключение"},
	{ID: "other", Title: "Другой VPN (по имени адаптера)", Hint: "укажите имя адаптера"},
}

// Title returns the display name of a VPN kind.
func Title(kind string) string {
	for _, k := range Kinds {
		if k.ID == kind {
			return k.Title
		}
	}
	if kind == "" {
		return "VPN"
	}
	return kind
}

// Adapter is a network adapter of this computer.
type Adapter struct {
	Kind  string `json:"kind,omitempty"` // "" for an ordinary (non-VPN) adapter
	Title string `json:"title,omitempty"`
	Name  string `json:"name"`           // friendly name ("Radmin VPN", "office" for a WireGuard tunnel)
	Desc  string `json:"desc,omitempty"` // driver description (Windows)
	IP    string `json:"ip"`
	Net   string `json:"net,omitempty"` // address/prefix
	ipnet *net.IPNet
}

// Label is a short human-readable name: "WireGuard (office)".
func (a Adapter) Label() string {
	t := Title(a.Kind)
	if a.Kind == "" {
		t = "адаптер"
	}
	if a.Name != "" && !strings.EqualFold(a.Name, t) {
		return t + " (" + a.Name + ")"
	}
	return t
}

// Contains reports whether ip is inside the adapter's subnet.
func (a Adapter) Contains(ip net.IP) bool {
	if a.ipnet == nil || ip == nil {
		return false
	}
	ones, _ := a.ipnet.Mask.Size()
	return ones < 32 && a.ipnet.Contains(ip)
}

// sysInfo is the platform-specific part (driver description, PPP flag).
type sysInfo struct {
	desc string
	ppp  bool // a dial-up/VPN connection of Windows (RAS)
}

// hasWord matches a keyword: short keywords ("wg", "zt", "tap", "tun") must
// be a whole word or a name prefix followed by a digit ("wg0", "tun1").
func hasWord(s, w string) bool {
	if len(w) > 3 {
		return strings.Contains(s, w)
	}
	for i := 0; i+len(w) <= len(s); i++ {
		if s[i:i+len(w)] != w {
			continue
		}
		before := i == 0 || !isAlnum(s[i-1])
		after := i+len(w) == len(s) || !isLetter(s[i+len(w)])
		if before && after {
			return true
		}
	}
	return false
}

func isLetter(b byte) bool { return b >= 'a' && b <= 'z' }
func isAlnum(b byte) bool  { return isLetter(b) || (b >= '0' && b <= '9') }

// Classify returns the VPN kind of an adapter or "" for an ordinary one.
func Classify(name, desc string, ppp bool, ip net.IP) string {
	s := strings.ToLower(name + " | " + desc)
	for _, k := range Kinds {
		for _, w := range k.words {
			if hasWord(s, w) {
				return k.ID
			}
		}
	}
	if ppp {
		return "ras"
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 26 {
		return "radmin" // Radmin VPN always uses 26.0.0.0/8
	}
	if strings.HasPrefix(strings.ToLower(name), "ppp") {
		return "ras" // Linux pppd (for development)
	}
	return ""
}

var (
	mu       sync.Mutex
	cache    []Adapter
	cachedAt time.Time
)

// All returns every active adapter with an IPv4 address (loopback excluded),
// VPN adapters first. The result is cached for 10 seconds.
func All() []Adapter {
	mu.Lock()
	defer mu.Unlock()
	if time.Since(cachedAt) < 10*time.Second && cache != nil {
		return cache
	}
	info := sysAdapters()
	var out []Adapter
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		si := info[ifc.Index]
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			ip4 := ipn.IP.To4()
			kind := Classify(ifc.Name, si.desc, si.ppp, ip4)
			ad := Adapter{Kind: kind, Name: ifc.Name, Desc: si.desc, IP: ip4.String(), Net: ipn.String(),
				ipnet: &net.IPNet{IP: ip4.Mask(ipn.Mask), Mask: ipn.Mask}}
			if kind != "" {
				ad.Title = Title(kind)
			}
			out = append(out, ad)
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Kind != "" && out[j].Kind == "" })
	cache, cachedAt = out, time.Now()
	return out
}

// Detect returns the VPN adapters only.
func Detect() []Adapter {
	var out []Adapter
	for _, a := range All() {
		if a.Kind != "" {
			out = append(out, a)
		}
	}
	return out
}

// ResetCache forces the next call to re-read the adapters.
func ResetCache() {
	mu.Lock()
	cachedAt = time.Time{}
	mu.Unlock()
}

// ErrDown means the VPN is not connected on this computer.
type ErrDown struct {
	Kind, Adapter string
}

func (e *ErrDown) Error() string {
	return e.Label() + " на этом компьютере не подключён"
}

// Label is the name of the missing VPN: "WireGuard (office)".
func (e *ErrDown) Label() string {
	if e.Adapter != "" {
		if e.Kind == "" || e.Kind == "other" {
			return "VPN-адаптер «" + e.Adapter + "»"
		}
		return Title(e.Kind) + " (" + e.Adapter + ")"
	}
	return Title(e.Kind)
}

// IsDown reports whether err is an ErrDown.
func IsDown(err error) (*ErrDown, bool) {
	var d *ErrDown
	if errors.As(err, &d) {
		return d, true
	}
	return nil, false
}

// Find selects the adapter used to reach target through a VPN:
//   - adapter set: the adapter with this name (any kind, case-insensitive);
//   - otherwise the adapter of the kind whose subnet contains target;
//   - otherwise the first adapter of the kind.
func Find(kind, adapter string, target net.IP) (Adapter, error) {
	return find(All(), kind, adapter, target)
}

func find(all []Adapter, kind, adapter string, target net.IP) (Adapter, error) {
	adapter = strings.TrimSpace(adapter)
	if adapter != "" {
		for _, a := range all {
			if strings.EqualFold(a.Name, adapter) {
				return a, nil
			}
		}
		return Adapter{}, &ErrDown{Kind: kind, Adapter: adapter}
	}
	if kind == "" || kind == "other" {
		return Adapter{}, errors.New("не указано имя VPN-адаптера")
	}
	var first *Adapter
	for i := range all {
		a := all[i]
		if a.Kind != kind {
			continue
		}
		if a.Contains(target) {
			return a, nil
		}
		if first == nil {
			first = &all[i]
		}
	}
	if first != nil {
		return *first, nil
	}
	return Adapter{}, &ErrDown{Kind: kind}
}
