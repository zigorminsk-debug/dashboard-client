package hw

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Found is a server management interface found by Discover: an ESXi host or
// vCenter (Kind "esxi") or a BMC with Redfish — iDRAC, iLO, XCC (Kind
// "redfish").
type Found struct {
	Kind    string
	Product string // "VMware ESXi 7.0.3 build-21930508", "Dell iDRAC (Redfish 1.11.0)"
}

// Discover checks whether addr (an IP or host name) is an ESXi / vCenter or a
// Redfish BMC. It sends no credentials: the vSphere ServiceContent and the
// Redfish service root are readable without a login. The whole check takes at
// most a few seconds; nil means «not found».
func Discover(ctx context.Context, addr string) *Found {
	return discover(ctx, addr, 443)
}

func discover(ctx context.Context, addr string, port int) *Found {
	t := Target{Address: addr, Port: port}
	hp := hostPort(t, 443)
	c, err := (&net.Dialer{Timeout: 700 * time.Millisecond}).DialContext(ctx, "tcp", hp)
	if err != nil {
		return nil // no HTTPS: neither ESXi nor a BMC
	}
	c.Close()
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	pc := newPinClient(t)
	pc.Timeout = 3 * time.Second
	defer pc.CloseIdleConnections()
	base := "https://" + hp
	// vSphere: RetrieveServiceContent works without a session
	e := &esxi{c: pc, url: base + "/sdk", version: "6.0"}
	if body, err := e.call(ctx, `<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>`); err == nil {
		if sc := body.find("returnval"); sc != nil {
			if name := strings.TrimSpace(sc.path("about", "fullName")); name != "" {
				return &Found{Kind: "esxi", Product: name}
			}
		}
	}
	// Redfish: the service root /redfish/v1/ is public by the standard
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/redfish/v1/", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "application/json")
	resp, err := pc.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	var root rfObj
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&root) != nil || root.str("RedfishVersion") == "" {
		return nil
	}
	return &Found{Kind: "redfish", Product: bmcProduct(root)}
}

// bmcProduct names the BMC by the service root: Vendor / Product, or the
// vendor key in Oem (older iDRAC and iLO do not fill Vendor).
func bmcProduct(root rfObj) string {
	p := strings.TrimSpace(root.str("Vendor") + " " + root.str("Product"))
	if p == "" {
		oem := root.obj("Oem")
		for _, v := range []struct{ key, name string }{{"Dell", "Dell iDRAC"}, {"Hpe", "HPE iLO"}, {"Hp", "HP iLO"},
			{"Lenovo", "Lenovo XClarity (XCC)"}, {"Supermicro", "Supermicro BMC"}, {"Ami", "AMI MegaRAC"}, {"Fujitsu", "Fujitsu iRMC"}} {
			if oem != nil && oem[v.key] != nil {
				p = v.name
				break
			}
		}
	}
	if p == "" {
		p = "BMC"
	}
	return p + " (Redfish " + root.str("RedfishVersion") + ")"
}
