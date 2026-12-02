package hw

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// A-15: a deeply nested answer is rejected instead of overflowing the stack
// in find(); text split by comments is collected in linear time.
func TestXMLHostile(t *testing.T) {
	deep := strings.Repeat("<a>", 1<<20)
	if _, err := parseXML(strings.NewReader(deep)); err != errXMLDepth {
		t.Fatalf("deep: %v", err)
	}
	ok := strings.Repeat("<a>", maxXMLDepth-1) + "<b>x</b>" + strings.Repeat("</a>", maxXMLDepth-1)
	root, err := parseXML(strings.NewReader(ok))
	if err != nil || root.find("b") == nil || root.find("b").Text != "x" {
		t.Fatalf("depth %d: %v", maxXMLDepth, err)
	}
	var b bytes.Buffer
	b.WriteString("<v>")
	for b.Len() < 8<<20 {
		b.WriteString("xy<!---->")
	}
	b.WriteString("</v>")
	t0 := time.Now()
	root, err = parseXML(&b)
	if err != nil || !strings.HasPrefix(root.find("v").Text, "xyxy") {
		t.Fatalf("split text: %v", err)
	}
	if d := time.Since(t0); d > 20*time.Second {
		t.Fatalf("split text took %v", d)
	}
}

// Fuzz (audit stage 3): any SOAP answer must parse or fail without panics,
// and the tree helpers must work on the result.
func FuzzParseXML(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body><RetrieveResult><objects><obj type="HostSystem">host-1</obj><propSet><name>summary</name><val xsi:type="HostListSummary"><x>1</x></val></propSet></objects></RetrieveResult></soapenv:Body></soapenv:Envelope>`))
	f.Add([]byte(`<namespaces><namespace><name>urn:vim25</name><version>8.0.2.0</version></namespace></namespaces>`))
	f.Add([]byte(`<!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;&a;</x>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		root, err := parseXML(bytes.NewReader(b))
		if err != nil {
			return
		}
		root.find("Envelope")
		root.findAll("namespace")
		root.path("Body", "Fault", "faultstring")
	})
}
