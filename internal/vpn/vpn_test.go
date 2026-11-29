package vpn

import (
	"net"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name, desc string
		ppp        bool
		ip         string
		want       string
	}{
		{"Radmin VPN", "Famatech Radmin VPN Ethernet Adapter", false, "26.10.20.30", "radmin"},
		{"Ethernet 5", "", false, "26.1.2.3", "radmin"},
		{"office", "WireGuard Tunnel", false, "10.8.0.2", "wireguard"},
		{"wg0", "", false, "10.8.0.2", "wireguard"},
		{"Ethernet 3", "TAP-Windows Adapter V9", false, "10.9.0.6", "openvpn"},
		{"OpenVPN Data Channel Offload", "OpenVPN Data Channel Offload", false, "10.9.0.6", "openvpn"},
		{"tun0", "", false, "10.9.0.6", "openvpn"},
		{"ZeroTier One [8056c2e21c000001]", "ZeroTier Virtual Port", false, "10.147.17.5", "zerotier"},
		{"Tailscale", "Tailscale Tunnel", false, "100.101.102.103", "tailscale"},
		{"Hamachi", "LogMeIn Hamachi Virtual Ethernet Adapter", false, "25.1.2.3", "hamachi"},
		{"Kerio Virtual Network", "Kerio Virtual Network Adapter", false, "192.168.100.5", "kerio"},
		{"Ideco VPN", "", true, "10.128.0.5", "ideco"},
		{"Офис Ideco", "Ideco", true, "10.128.0.5", "ideco"},
		{"Офис (L2TP)", "WAN Miniport (L2TP)", true, "192.168.200.10", "ras"},
		{"Ethernet 4", "Fortinet SSL VPN Virtual Ethernet Adapter", false, "10.212.134.200", "forticlient"},
		{"Ethernet 6", "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter for Windows x64", false, "10.10.10.10", "anyconnect"},
		{"VPN - VPN Client", "VPN Client Adapter - VPN", false, "192.168.30.10", "softether"},
		{"Ethernet", "Intel(R) Ethernet Connection I219-V", false, "192.168.1.10", ""},
		{"Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", false, "192.168.1.11", ""},
		{"Laptop", "Realtek PCIe GbE Family Controller", false, "10.0.0.5", ""},   // no false "tap"/"tun"/"wg"
		{"Tunnelbear", "", false, "10.0.0.6", ""},                                 // "tun" only as a whole word
		{"Bluetooth Network Connection", "Bluetooth Device (PAN)", false, "", ""}, // nothing
	}
	for _, c := range cases {
		if got := Classify(c.name, c.desc, c.ppp, net.ParseIP(c.ip)); got != c.want {
			t.Errorf("Classify(%q, %q) = %q, want %q", c.name, c.desc, got, c.want)
		}
	}
}

func mk(kind, name, cidr string) Adapter {
	ip, n, _ := net.ParseCIDR(cidr)
	return Adapter{Kind: kind, Name: name, IP: ip.String(), Net: cidr, ipnet: n}
}

func TestFind(t *testing.T) {
	all := []Adapter{
		mk("wireguard", "office-a", "10.8.0.2/32"),
		mk("wireguard", "office-b", "10.9.0.2/24"),
		mk("radmin", "Radmin VPN", "26.1.2.3/8"),
		mk("", "Ethernet", "192.168.1.10/24"),
	}
	if a, err := find(all, "wireguard", "", net.ParseIP("10.9.0.50")); err != nil || a.Name != "office-b" {
		t.Fatalf("subnet match: %v %v", a.Name, err)
	}
	if a, err := find(all, "wireguard", "", net.ParseIP("172.16.0.1")); err != nil || a.Name != "office-a" {
		t.Fatalf("first of kind: %v %v", a.Name, err)
	}
	if a, err := find(all, "wireguard", "OFFICE-B", nil); err != nil || a.Name != "office-b" {
		t.Fatalf("by name: %v %v", a.Name, err)
	}
	if a, err := find(all, "other", "Ethernet", nil); err != nil || a.IP != "192.168.1.10" {
		t.Fatalf("other by name: %v %v", a.Name, err)
	}
	_, err := find(all, "openvpn", "", nil)
	if d, ok := IsDown(err); !ok || d.Kind != "openvpn" || d.Label() != "OpenVPN" {
		t.Fatalf("missing kind must be ErrDown: %v", err)
	}
	_, err = find(all, "wireguard", "home", nil)
	if d, ok := IsDown(err); !ok || d.Label() != "WireGuard (home)" {
		t.Fatalf("missing adapter: %v", err)
	}
	if _, err := find(all, "other", "", nil); err == nil {
		t.Fatal("other without adapter name must fail")
	}
}

func TestAllDoesNotPanic(t *testing.T) {
	for _, a := range All() {
		if a.IP == "" || a.Name == "" {
			t.Errorf("bad adapter %+v", a)
		}
	}
}
