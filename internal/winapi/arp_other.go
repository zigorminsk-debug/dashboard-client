//go:build !windows

package winapi

import (
	"bufio"
	"net"
	"os"
	"strings"
)

// ArpTable reads /proc/net/arp (Linux).
func ArpTable() ([]ArpEntry, error) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []ArpEntry
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 4 || fl[2] == "0x0" { // incomplete
			continue
		}
		ip := net.ParseIP(fl[0])
		mac, err := net.ParseMAC(fl[3])
		if ip == nil || err != nil {
			continue
		}
		out = append(out, ArpEntry{IP: ip, MAC: mac, Static: fl[2] == "0x6"})
	}
	return out, nil
}
