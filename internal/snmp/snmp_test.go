package snmp

import (
	"context"
	"testing"
	"time"
)

func TestOIDCodec(t *testing.T) {
	for _, o := range []string{"1.3.6.1.2.1.1.3.0", "1.3.6.1.4.1.14988.1.1.1.3.1.4.200", "1.3.6.1.2.1.31.1.1.1.6.4294967295"} {
		b, err := encodeOID(o)
		if err != nil {
			t.Fatal(err)
		}
		_, val, _, _ := berRead(b)
		if got := decodeOID(val); got != o {
			t.Fatalf("oid %s -> %s", o, got)
		}
	}
	for _, v := range []int64{0, 1, 127, 128, 255, 256, -1, -129, 1 << 30} {
		_, val, _, _ := berRead(berInt(v))
		if got := berSigned(val); got != v {
			t.Fatalf("int %d -> %d", v, got)
		}
	}
}

func TestFakeAndClient(t *testing.T) {
	f, err := NewFake("public", map[string]Value{
		"1.3.6.1.2.1.1.5.0":           {Type: OctetString, Bytes: []byte("ups-1")},
		"1.3.6.1.2.1.33.1.2.4.0":      {Type: Integer, Int: 95},
		"1.3.6.1.2.1.33.1.2.3.0":      {Type: Integer, Int: 40},
		"1.3.6.1.2.1.43.11.1.1.9.1.1": {Type: Integer, Int: 10},
		"1.3.6.1.2.1.43.11.1.1.9.1.2": {Type: Integer, Int: 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c := &Client{Addr: f.Addr(), Community: "public", Timeout: time.Second}
	v, err := c.Get(context.Background(), "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.33.1.2.4.0", "1.3.6.1.2.1.1.1.0")
	if err != nil || len(v) != 3 || v[0].String() != "ups-1" || v[1].Int != 95 || !v[2].Missing() {
		t.Fatal(v, err)
	}
	w, err := c.Walk(context.Background(), "1.3.6.1.2.1.43.11.1.1.9", 10)
	if err != nil || len(w) != 2 || w[1].Int != 20 {
		t.Fatal(w, err)
	}
	f.Set("1.3.6.1.2.1.33.1.2.4.0", Value{Type: Integer, Int: 50})
	if v, _ := c.Get(context.Background(), "1.3.6.1.2.1.33.1.2.4.0"); v[0].Int != 50 {
		t.Fatal(v)
	}
	bad := &Client{Addr: f.Addr(), Community: "x", Timeout: 200 * time.Millisecond}
	if _, err := bad.Get(context.Background(), "1.3.6.1.2.1.1.5.0"); err == nil {
		t.Fatal("wrong community must fail")
	}
}
