package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Пинг выключен — проверок пинга быть не должно, даже когда других проверок
// тоже нет (раньше пинг подменялся принудительно: узлы с закрытым ICMP
// падали с «превышен интервал ожидания», хотя пинг был выключен в настройках).
func TestRunPingDisabled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, ok, _, errs := Run(ctx, Target{Address: "127.0.0.1", Ping: false, Timeout: 3 * time.Second})
	if !ok {
		t.Fatalf("узел без проверок должен считаться доступным, ошибки: %v", errs)
	}
	if len(errs) != 0 {
		t.Fatalf("ошибок быть не должно: %v", errs)
	}
	// выключенный пинг + заданный порт: только TCP, без пинга
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("нет локального слушателя:", err)
	}
	defer l.Close()
	go func() { // принимать соединения: без этого backlog копится и проверка падает
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	checks, ok, _, errs := Run(ctx, Target{Address: "127.0.0.1", Ping: false, Ports: []int{port}, Timeout: 3 * time.Second})
	if !ok || len(errs) != 0 {
		t.Fatalf("TCP к слушающему порту не должен падать… ok=%v errs=%v", ok, errs)
	}
	for _, c := range checks {
		if c.Name == "ping" {
			t.Fatal("пинг выключен, но проверка пинга выполнена")
		}
	}
	found := false
	for _, c := range checks {
		if strings.HasPrefix(c.Name, "tcp/") {
			found = true
		}
	}
	if !found {
		t.Fatalf("нет проверки TCP-порта: %v", checks)
	}
	// пинг включён — проверка пинга выполняется
	checks, _, _, _ = Run(ctx, Target{Address: "127.0.0.1", Ping: true, Timeout: 3 * time.Second})
	found = false
	for _, c := range checks {
		if c.Name == "ping" {
			found = true
		}
	}
	if !found {
		t.Fatalf("пинг включён, но проверки пинга нет: %v", checks)
	}
}

// TestHTTPCertDays — HTTPS-зонд отдаёт срок сертификата (1.0.252): лист от CA
// помечается, самоподписанный (роутеры) — нет; HTTP — тоже нет.
func TestHTTPCertDays(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// httptest: самоподписанный сертификат — CertDays не выставляется
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	u := strings.TrimPrefix(srv.URL, "https://")
	r := HTTP(ctx, "https://"+u+"/", srv.URL[strings.LastIndex(srv.URL, ":")+1:], nil, 3*time.Second)
	if !r.OK {
		t.Fatalf("https: %+v", r)
	}
	if r.CertDays != nil {
		t.Fatalf("самоподписанный сертификат не должен помечаться: %v", *r.CertDays)
	}
	// http без TLS
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv2.Close()
	addr2 := srv2.URL[strings.LastIndex(srv2.URL, ":")+1:]
	r2 := HTTP(ctx, "http://"+strings.TrimPrefix(srv2.URL, "http://")+"/", addr2, nil, 3*time.Second)
	if !r2.OK || r2.CertDays != nil {
		t.Fatalf("http: %+v", r2)
	}
}

// TestHTTPCertDaysCASigned — лист, подписанный CA (Subject != Issuer),
// помечается: срок листа попадает в CertDays.
func TestHTTPCertDaysCASigned(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject: pkix.Name{CommonName: "example.test"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(10 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}}}
	srv.StartTLS()
	defer srv.Close()
	addr := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	r := HTTP(ctx, "https://"+strings.TrimPrefix(srv.URL, "https://")+"/", addr, nil, 3*time.Second)
	if !r.OK {
		t.Fatalf("https CA: %+v", r)
	}
	if r.CertDays == nil || *r.CertDays < 9 || *r.CertDays > 10 {
		t.Fatalf("CertDays: %v, надо ~10", r.CertDays)
	}
}
