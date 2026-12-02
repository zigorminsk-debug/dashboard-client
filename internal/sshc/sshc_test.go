package sshc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func startTest(t *testing.T, s *TestServer) string {
	addr, err := s.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return addr
}

func TestRunCommands(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	big := strings.Repeat("/ip address add address=10.0.0.1/24 interface=bridge\n", 40000) // ~2 MB: window adjust
	for _, tc := range []struct{ kex, mac string }{
		{"curve25519-sha256", "hmac-sha2-256"},
		{"diffie-hellman-group14-sha256", "hmac-sha2-256-etm@openssh.com"},
		{"diffie-hellman-group14-sha1", "hmac-sha1"},
	} {
		t.Run(tc.kex, func(t *testing.T) {
			s := &TestServer{Kex: tc.kex, MAC: tc.mac, User: "admin", Password: "p@ss", Key: key,
				Commands: map[string]string{"/export": big, "/system resource print": "version: 7.16\n"}}
			addr := startTest(t, s)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := Dial(ctx, addr, Config{User: "admin", Password: "p@ss"})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			pub := key.Public().(ed25519.PublicKey)
			if want := Fingerprint(newMsg(0).str("ssh-ed25519").string(pub).b[1:]); c.HostKey != want {
				t.Errorf("fingerprint %s, want %s", c.HostKey, want)
			}
			if !strings.Contains(c.Banner, "Authorized") || c.ServerVersion != "SSH-2.0-FakeRouter" {
				t.Errorf("banner %q version %q", c.Banner, c.ServerVersion)
			}
			out, err := c.Run(ctx, "/export")
			if err != nil || string(out) != big {
				t.Fatalf("export: %d bytes, err %v", len(out), err)
			}
			out, err = c.Run(ctx, "/system resource print")
			if err != nil || string(out) != "version: 7.16\n" {
				t.Fatalf("second command on the same connection: %q %v", out, err)
			}
			out, err = c.Run(ctx, "/nonsense")
			var ee *ExitError
			if !errors.As(err, &ee) || ee.Status != 1 || string(out) != "bad command" {
				t.Fatalf("failing command: %q %v", out, err)
			}
		})
	}
}

func TestAuthAndHostKeyErrors(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	s := &TestServer{User: "admin", Password: "right", Key: key}
	addr := startTest(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := Dial(ctx, addr, Config{User: "admin", Password: "wrong"}); err != AuthError {
		t.Errorf("wrong password: %v", err)
	}
	_, err := Dial(ctx, addr, Config{User: "admin", Password: "right", HostKey: "SHA256:something-else"})
	var hk *HostKeyError
	if !errors.As(err, &hk) || hk.Want != "SHA256:something-else" || !strings.HasPrefix(hk.Got, "SHA256:") {
		t.Errorf("changed host key: %v", err)
	}
	c, err := Dial(ctx, addr, Config{User: "admin", Password: "right"})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	// remembered key: accepted
	c, err = Dial(ctx, addr, Config{User: "admin", Password: "right", HostKey: c.HostKey})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			// read the client greeting first: closing a socket with unread
			// data makes Windows reset the connection and drop our reply
			buf := make([]byte, 64)
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			c.Read(buf)
			c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			time.Sleep(200 * time.Millisecond)
			c.Close()
		}
	}()
	if _, err := Dial(ctx, ln.Addr().String(), Config{User: "a", Password: "b"}); err == nil || !strings.Contains(err.Error(), "не SSH") {
		t.Errorf("not an SSH server: %v", err)
	}
}

func TestShellFallback(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	s := &TestServer{User: "admin", Password: "x", Key: key, NoExec: true,
		Commands: map[string]string{"show running-config": "! $$$ Model: Keenetic Giga\nsystem\n    hostname Office\n!\n"}}
	addr := startTest(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, addr, Config{User: "admin", Password: "x"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Run(ctx, "show running-config"); err == nil || !strings.Contains(err.Error(), "exec") {
		t.Fatalf("exec should be refused: %v", err)
	}
	out, err := c.Shell(ctx, []string{"show running-config", "exit"}, 2*time.Second)
	if err != nil || !strings.Contains(string(out), "hostname Office") {
		t.Fatalf("shell: %q %v", out, err)
	}
}

// Strict key exchange (Terrapin countermeasure, CVE-2023-48795): with a
// strict server the sequence numbers restart at NEWKEYS, and a message
// injected before KEXINIT breaks the handshake instead of being skipped.
func TestStrictKex(t *testing.T) {
	cmds := map[string]string{"/system resource print": "version: 7.16\n"}
	for _, tc := range []struct {
		name          string
		strict, noise bool
		ok            bool
	}{
		{"strict", true, false, true},
		{"strict-with-injected-message", true, true, false},
		{"not-strict-with-ignore", false, true, true}, // old servers may send IGNORE first
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &TestServer{User: "admin", Password: "p", Commands: cmds, Strict: tc.strict, NoiseInKex: tc.noise, MAC: "hmac-sha2-256-etm@openssh.com"}
			addr := startTest(t, s)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := Dial(ctx, addr, Config{User: "admin", Password: "p"})
			if !tc.ok {
				if err == nil || !strings.Contains(err.Error(), "Terrapin") {
					c.Close()
					t.Fatalf("injected message accepted: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if out, err := c.Run(ctx, "/system resource print"); err != nil || string(out) != "version: 7.16\n" {
				t.Fatalf("run: %q %v", out, err)
			}
		})
	}
}

// A hostile server sending an endless greeting line must not make the client
// read it all into memory.
func TestHostileGreeting(t *testing.T) {
	s := &TestServer{Hostile: true}
	addr := startTest(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	_, err := Dial(ctx, addr, Config{User: "a", Password: "b"})
	if err == nil || !strings.Contains(err.Error(), "слишком длинная") {
		t.Fatalf("err %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}
