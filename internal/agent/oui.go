package agent

import (
	"fmt"
	"net"
)

// ouiVendors maps the MAC prefixes (OUI) of equipment typical for small
// offices to the manufacturer. The list is intentionally short: it helps
// to recognise routers, cameras, printers and virtual machines at a glance.
var ouiVendors = map[string]string{}

func init() {
	add := func(vendor string, prefixes ...string) {
		for _, p := range prefixes {
			ouiVendors[p] = vendor
		}
	}
	add("MikroTik", "4C5E0C", "64D154", "6C3B6B", "D4CA6D", "E48D8C", "CC2DE0", "B869F4", "488F5A", "18FD74", "DC2C6E", "2CC81B", "085531", "744D28", "C4AD34")
	add("Keenetic", "50FF20")
	add("Zyxel", "001349", "4C9EFF", "B0B2DC", "EC43F6", "5CF4AB", "404A03")
	add("TP-Link", "50C7BF", "14CC20", "F4F26D", "98DAC4", "C04A00", "EC086B", "60E327", "A0F3C1", "B04E26", "18A6F7", "30B5C2", "54A703", "AC84C6", "98DED0", "D807B6")
	add("Ubiquiti", "24A43C", "0418D6", "687251", "802AA8", "FCECDA", "788A20", "7483C2", "E063DA", "B4FBE4", "F09FC2", "18E829", "44D9E7", "245A4C", "70A741")
	add("Hikvision", "4419B6", "2857BE", "C056E3", "BCAD28", "54C415", "4CBD8F", "A41437", "1868CB", "8CE748", "E0BAAD", "C42F90")
	add("Dahua", "3CEF8C", "9002A9", "4C11BF", "38AF29", "E0508B", "A0BD1D", "14A78B", "BC325F")
	add("Synology", "001132")
	add("HP", "3CD92B", "9C8E99", "A0D3C1", "10604B", "705A0F", "001E0B")
	add("Canon", "001E8F", "2C9EFC")
	add("Epson", "64EB8C", "0026AB")
	add("Brother", "008077", "30055C")
	add("Kyocera", "00C0EE")
	add("Supermicro", "002590", "AC1F6B", "0CC47A", "3CECEF")
	add("Realtek", "00E04C")
	add("Raspberry Pi", "B827EB", "DCA632", "E45F01", "D83ADD", "28CDC1")
	add("VMware (виртуальная машина)", "005056", "000C29", "000569")
	add("Hyper-V (виртуальная машина)", "00155D")
	add("VirtualBox (виртуальная машина)", "080027")
	add("QEMU/KVM (виртуальная машина)", "525400")
}

// Vendor returns the manufacturer of a network card by its MAC address.
func Vendor(mac net.HardwareAddr) string {
	if len(mac) < 3 {
		return ""
	}
	if v, ok := ouiVendors[fmt.Sprintf("%02X%02X%02X", mac[0], mac[1], mac[2])]; ok {
		return v
	}
	if mac[0]&2 != 0 {
		return "случайный MAC (телефон/ноутбук)"
	}
	return ""
}
