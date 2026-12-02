package sshc

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"
)

// Fuzz tests (security audit, stage 3): the parsers that read data from an
// SSH server must not panic or allocate without bound on any input.
// Run: go test ./internal/sshc -run '^$' -fuzz FuzzReadPacket -fuzztime 60s

// pipeConn feeds fixed bytes as a net.Conn.
type pipeConn struct {
	net.Conn
	r *bytes.Reader
}

func (p pipeConn) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p pipeConn) Write(b []byte) (int, error) { return len(b), nil }
func (p pipeConn) Close() error                { return nil }
func (p pipeConn) SetDeadline(time.Time) error { return nil }

func FuzzReadPacket(f *testing.F) {
	var buf bytes.Buffer
	for _, p := range [][]byte{{msgKexInit, 1, 2, 3}, newMsg(msgDisconnect).uint32(2).str("bye").str("").b, newMsg(msgIgnore).str("x").b} {
		w := &recConn{w: &buf}
		tt := &transport{conn: w}
		tt.writePacket(p)
	}
	f.Add(buf.Bytes(), false, false)
	f.Add([]byte{0, 0, 0, 12, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, true, false)
	f.Add([]byte{0xff, 0xff, 0xff, 0xff}, true, true)
	f.Fuzz(func(t *testing.T, data []byte, keyed, etm bool) {
		tr := newTransport(pipeConn{r: bytes.NewReader(data)})
		if keyed {
			mac := "hmac-sha2-256"
			if etm {
				mac += "-etm@openssh.com"
			}
			k := make([]byte, 64)
			tr.in, _ = newDirection("aes128-ctr", mac, k, k, k)
		}
		for i := 0; i < 8; i++ {
			p, err := tr.readMsg()
			if err != nil {
				return
			}
			if len(p) == 0 {
				t.Fatal("empty message returned without error")
			}
		}
	})
}

type recConn struct {
	net.Conn
	w *bytes.Buffer
}

func (c *recConn) Write(b []byte) (int, error) { return c.w.Write(b) }

func FuzzReadVersion(f *testing.F) {
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	f.Add([]byte("banner\r\nSSH-1.99-x\n"))
	f.Add([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := readVersion(bufio.NewReader(bytes.NewReader(data)))
		if err == nil && len(v) > maxVersionLine {
			t.Fatalf("version line of %d bytes accepted", len(v))
		}
	})
}

func FuzzVerifyHostSig(f *testing.F) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	blob := newMsg(0).str("ssh-ed25519").string(pub).b[1:]
	sig := newMsg(0).str("ssh-ed25519").string(ed25519.Sign(priv, []byte("H"))).b[1:]
	f.Add("ssh-ed25519", blob, []byte("H"), sig)
	f.Add("ssh-rsa", newMsg(0).str("ssh-rsa").string([]byte{1, 0, 1}).string(bytes.Repeat([]byte{0xff}, 128)).b[1:], []byte("H"), newMsg(0).str("ssh-rsa").string(make([]byte, 128)).b[1:])
	f.Add("ecdsa-sha2-nistp256", newMsg(0).str("ecdsa-sha2-nistp256").str("nistp256").string([]byte{4, 1, 2}).b[1:], []byte("H"), []byte{0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, algo string, blob, data, sig []byte) {
		verifyHostSig(algo, blob, data, sig) // must not panic
	})
}

// FuzzServerMessages: the KEXINIT, KEX reply, auth and channel parsers on a
// hostile server's messages (after the key exchange: plain transport).
func FuzzServerMessages(f *testing.F) {
	f.Add([]byte{msgUserauthInfoReq, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16})
	f.Add(newMsg(msgChannelOpenOK).uint32(0).uint32(5).uint32(1 << 20).uint32(1 << 15).b)
	f.Add(newMsg(msgUserauthFailure).str("password,keyboard-interactive").bool(false).b)
	f.Fuzz(func(t *testing.T, msg []byte) {
		if len(msg) == 0 {
			return
		}
		var buf bytes.Buffer
		w := &transport{conn: &recConn{w: &buf}}
		for i := 0; i < 3; i++ { // the same message several times: auth loops, channel loops
			w.writePacket(msg)
		}
		tr := newTransport(pipeConn{r: bytes.NewReader(buf.Bytes())})
		c := &Client{t: tr}
		switch i := msg[0] % 3; i {
		case 0:
			c.auth(Config{User: "u", Password: "p"})
		case 1:
			c.channel()
		default:
			c.collect(0, 0, 0)
		}
		if len(c.Banner) > maxBanner {
			t.Fatalf("banner %d bytes", len(c.Banner))
		}
	})
}
