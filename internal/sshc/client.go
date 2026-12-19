package sshc

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

const clientVersion = "SSH-2.0-Zentrix CSL"

// Strict key exchange markers (OpenSSH 9.6+, Terrapin countermeasure): the
// client offers kexStrictC; when the server offers kexStrictS both reset the
// sequence numbers at NEWKEYS and allow nothing but the exchange before it.
const (
	kexStrictC = "kex-strict-c-v00@openssh.com"
	kexStrictS = "kex-strict-s-v00@openssh.com"
)

// Limits on what a (possibly hostile) server may send before the key
// exchange and as a login banner: the version line is at most 255 bytes
// (RFC 4253 4.2), lines before it are rarely longer than a few dozen.
const (
	maxVersionLine = 1024
	maxPreVersion  = 50
	maxBanner      = 8 << 10
)

// Config describes how to log in.
type Config struct {
	User     string
	Password string
	// HostKey is the expected SHA256 fingerprint of the server key
	// ("SHA256:..."); empty accepts any key (trust on first use: the caller
	// stores Client.HostKey after the first successful connection).
	HostKey string
	Timeout time.Duration // whole session, default 30 s
}

// HostKeyError means the server key differs from the remembered one.
type HostKeyError struct{ Want, Got string }

func (e *HostKeyError) Error() string {
	return "ключ SSH-сервера изменился (был " + e.Want + ", сейчас " + e.Got + "). Если роутер меняли или сбрасывали — нажмите «Сбросить ключ»; иначе возможен перехват соединения"
}

// AuthError means the login or password was rejected.
var AuthError = errors.New("неверный логин или пароль")

// Client is an authenticated SSH connection.
type Client struct {
	t             *transport
	mu            sync.Mutex
	nextChan      uint32
	HostKey       string // SHA256 fingerprint of the server key
	ServerVersion string
	Banner        string
}

// Dial connects and logs in.
func Dial(ctx context.Context, addr string, cfg Config) (*Client, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	dl := time.Now().Add(cfg.Timeout)
	if cd, ok := ctx.Deadline(); ok && cd.Before(dl) {
		dl = cd
	}
	conn.SetDeadline(dl)
	c, err := handshake(conn, cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func handshake(conn net.Conn, cfg Config) (*Client, error) {
	t := newTransport(conn)
	if _, err := conn.Write([]byte(clientVersion + "\r\n")); err != nil {
		return nil, err
	}
	serverVersion, err := readVersion(t.br)
	if err != nil {
		return nil, err
	}
	// KEXINIT
	cookie := make([]byte, 16)
	if _, err := rand.Read(cookie); err != nil {
		return nil, err
	}
	myInit := newMsg(msgKexInit).bytes(cookie).
		str(joinList(append(append([]string{}, kexAlgos...), kexStrictC))).str(joinList(hostKeyAlgos)).
		str(joinList(cipherAlgos)).str(joinList(cipherAlgos)).
		str(joinList(macAlgos)).str(joinList(macAlgos)).
		str("none").str("none").str("").str("").bool(false).uint32(0).b
	if err := t.writePacket(myInit); err != nil {
		return nil, err
	}
	srvInit, err := t.readMsg()
	if err != nil {
		return nil, fmt.Errorf("ssh: %v", err)
	}
	if srvInit[0] != msgKexInit {
		return nil, fmt.Errorf("ssh: ожидался KEXINIT, получено %d", srvInit[0])
	}
	if len(srvInit) < 17 {
		return nil, errShort
	}
	r := &reader{b: srvInit[17:]}
	sKex, sHost := nameList(r.string()), nameList(r.string())
	sEncCS, sEncSC := nameList(r.string()), nameList(r.string())
	sMacCS, sMacSC := nameList(r.string()), nameList(r.string())
	sCompCS, sCompSC := nameList(r.string()), nameList(r.string())
	r.string()
	r.string()
	guess := r.bool()
	if r.err != nil {
		return nil, r.err
	}
	if contains(sKex, kexStrictS) {
		if t.skipped > 0 || t.inSeq != 1 {
			return nil, errors.New("ssh: сервер прислал лишние сообщения до KEXINIT при строгом обмене ключами (возможна атака Terrapin)")
		}
		t.strictKex = true
	}
	kex := pick(kexAlgos, sKex)
	hk := pick(hostKeyAlgos, sHost)
	encCS, encSC := pick(cipherAlgos, sEncCS), pick(cipherAlgos, sEncSC)
	macCS, macSC := pick(macAlgos, sMacCS), pick(macAlgos, sMacSC)
	if pick([]string{"none"}, sCompCS) == "" || pick([]string{"none"}, sCompSC) == "" {
		return nil, errors.New("ssh: сервер требует сжатие")
	}
	for _, x := range []struct{ what, v string }{{"обмена ключами", kex}, {"ключа сервера", hk}, {"шифрования", encCS}, {"шифрования", encSC}, {"MAC", macCS}, {"MAC", macSC}} {
		if x.v == "" {
			return nil, fmt.Errorf("ssh: нет общего алгоритма %s с сервером (%s)", x.what, serverVersion)
		}
	}
	if guess && (len(sKex) == 0 || sKex[0] != kex || len(sHost) == 0 || sHost[0] != hk) {
		// the server sent a wrong guess packet: discard it
		if _, err := t.readMsg(); err != nil {
			return nil, err
		}
	}
	var hi builder
	hi.str(clientVersion).str(serverVersion).string(myInit).string(srvInit)
	res, err := t.clientKex(kex, hi.b, hk)
	if err != nil {
		return nil, err
	}
	fp := Fingerprint(res.hostKey)
	if cfg.HostKey != "" && cfg.HostKey != fp {
		return nil, &HostKeyError{Want: cfg.HostKey, Got: fp}
	}
	if err := t.writePacket([]byte{msgNewKeys}); err != nil {
		return nil, err
	}
	if t.strictKex {
		t.outSeq = 0
	}
	p, err := t.readMsg()
	if err != nil {
		return nil, err
	}
	if p[0] != msgNewKeys {
		return nil, fmt.Errorf("ssh: ожидался NEWKEYS, получено %d", p[0])
	}
	if t.strictKex {
		t.inSeq, t.strictKex = 0, false
	}
	h := kexHash(kex)
	sid := res.H
	ivLen := 16
	in, err := newDirection(encSC, macSC,
		deriveKey(h, res.K, res.H, sid, 'B', ivLen), deriveKey(h, res.K, res.H, sid, 'D', cipherKeyLen(encSC)), deriveKey(h, res.K, res.H, sid, 'F', macKeyLen(macSC)))
	if err != nil {
		return nil, err
	}
	out, err := newDirection(encCS, macCS,
		deriveKey(h, res.K, res.H, sid, 'A', ivLen), deriveKey(h, res.K, res.H, sid, 'C', cipherKeyLen(encCS)), deriveKey(h, res.K, res.H, sid, 'E', macKeyLen(macCS)))
	if err != nil {
		return nil, err
	}
	t.in, t.out = in, out
	c := &Client{t: t, HostKey: fp, ServerVersion: serverVersion}
	if err := c.auth(cfg); err != nil {
		return nil, err
	}
	return c, nil
}

var errLongLine = errors.New("ssh: слишком длинная строка приветствия сервера")

// readLine reads one line of at most max bytes (a hostile server could
// otherwise send gigabytes without a newline).
func readLine(br *bufio.Reader, max int) (string, error) {
	var b []byte
	for {
		c, err := br.ReadByte()
		if err != nil {
			return string(b), err
		}
		if c == '\n' {
			return string(b), nil
		}
		if len(b) >= max {
			return "", errLongLine
		}
		b = append(b, c)
	}
}

func readVersion(br *bufio.Reader) (string, error) {
	other := false // the server printed something that is not an SSH greeting
	for i := 0; i < maxPreVersion; i++ {
		line, err := readLine(br, maxVersionLine)
		if err == errLongLine {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return "", fmt.Errorf("ssh: неподдерживаемая версия протокола %q", line)
			}
			return line, nil
		}
		if line != "" {
			other = true
		}
		if err != nil {
			if other {
				return "", errors.New("ssh: на этом порту не SSH-сервер")
			}
			return "", fmt.Errorf("ssh: сервер не ответил: %v", err)
		}
	}
	return "", errors.New("ssh: на этом порту не SSH-сервер")
}

func (c *Client) auth(cfg Config) error {
	t := c.t
	if err := t.writePacket(newMsg(msgServiceRequest).str("ssh-userauth").b); err != nil {
		return err
	}
	p, err := t.readMsg()
	if err != nil {
		return err
	}
	if p[0] != msgServiceAccept {
		return fmt.Errorf("ssh: сервер отклонил запрос авторизации (%d)", p[0])
	}
	tried := map[string]bool{}
	method := "password"
	for {
		tried[method] = true
		var req []byte
		if method == "password" {
			req = newMsg(msgUserauthRequest).str(cfg.User).str("ssh-connection").str("password").bool(false).str(cfg.Password).b
		} else {
			req = newMsg(msgUserauthRequest).str(cfg.User).str("ssh-connection").str("keyboard-interactive").str("").str("").b
		}
		if err := t.writePacket(req); err != nil {
			return err
		}
	wait:
		p, err := t.readMsg()
		if err != nil {
			return err
		}
		switch p[0] {
		case msgUserauthSuccess:
			return nil
		case msgUserauthBanner:
			r := &reader{b: p[1:]}
			if b := r.str(); len(c.Banner) < maxBanner {
				if len(c.Banner)+len(b) > maxBanner {
					b = b[:maxBanner-len(c.Banner)]
				}
				c.Banner += b
			}
			goto wait
		case msgUserauthInfoReq:
			if method == "password" {
				return errors.New("сервер требует сменить пароль")
			}
			r := &reader{b: p[1:]}
			r.str() // name
			r.str() // instruction
			r.str() // language
			n := r.uint32()
			if r.err != nil || n > 16 {
				return errShort
			}
			resp := newMsg(msgUserauthInfoRes).uint32(n)
			for i := uint32(0); i < n; i++ {
				r.str()
				r.bool()
				resp.str(cfg.Password)
			}
			if err := t.writePacket(resp.b); err != nil {
				return err
			}
			goto wait
		case msgUserauthFailure:
			r := &reader{b: p[1:]}
			methods := nameList(r.string())
			next := ""
			for _, m := range []string{"password", "keyboard-interactive"} {
				for _, sm := range methods {
					if sm == m && !tried[m] {
						next = m
						break
					}
				}
				if next != "" {
					break
				}
			}
			if next == "" {
				if len(tried) > 0 && (contains(methods, "password") || contains(methods, "keyboard-interactive")) {
					return AuthError
				}
				return fmt.Errorf("сервер не принимает вход по паролю (разрешено: %s)", strings.Join(methods, ", "))
			}
			method = next
		default:
			return fmt.Errorf("ssh: неожиданное сообщение %d при входе", p[0])
		}
	}
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// Close ends the session.
func (c *Client) Close() error {
	c.t.writePacket(newMsg(msgDisconnect).uint32(11).str("bye").str("").b)
	return c.t.conn.Close()
}

// ExitError is a non-zero exit status of a remote command.
type ExitError struct{ Status uint32 }

func (e *ExitError) Error() string {
	return fmt.Sprintf("команда завершилась с кодом %d", e.Status)
}

// channel opens a session channel and returns the remote channel id.
func (c *Client) channel() (local, remote uint32, err error) {
	local = c.nextChan
	c.nextChan++
	if err := c.t.writePacket(newMsg(msgChannelOpen).str("session").uint32(local).uint32(4 << 20).uint32(32 << 10).b); err != nil {
		return 0, 0, err
	}
	for {
		p, err := c.t.readMsg()
		if err != nil {
			return 0, 0, err
		}
		r := &reader{b: p[1:]}
		switch p[0] {
		case msgChannelOpenOK:
			r.uint32()
			remote = r.uint32()
			return local, remote, r.err
		case msgChannelOpenErr:
			r.uint32()
			code := r.uint32()
			return 0, 0, fmt.Errorf("ssh: сервер отказал в открытии сеанса (%d %s)", code, r.str())
		default:
			if err := c.handleOther(p); err != nil {
				return 0, 0, err
			}
		}
	}
}

// handleOther answers global requests and ignores unrelated messages.
func (c *Client) handleOther(p []byte) error {
	switch p[0] {
	case msgGlobalRequest:
		r := &reader{b: p[1:]}
		r.str()
		if r.bool() {
			return c.t.writePacket([]byte{msgRequestFailure})
		}
	case msgKexInit:
		return errors.New("ssh: повторный обмен ключами не поддерживается")
	}
	return nil
}

// request sends a channel request and waits for its reply.
func (c *Client) request(remote uint32, b *builder) error {
	if err := c.t.writePacket(b.b); err != nil {
		return err
	}
	for {
		p, err := c.t.readMsg()
		if err != nil {
			return err
		}
		switch p[0] {
		case msgChannelSuccess:
			return nil
		case msgChannelFailure:
			return errRequestFailed
		case msgChannelWindow:
		default:
			if err := c.handleOther(p); err != nil {
				return err
			}
		}
	}
}

var errRequestFailed = errors.New("ssh: сервер отклонил запрос")

// Run executes a command and returns its output (stdout followed by stderr).
func (c *Client) Run(ctx context.Context, cmd string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if dl, ok := ctx.Deadline(); ok {
		c.t.conn.SetDeadline(dl)
	}
	local, remote, err := c.channel()
	if err != nil {
		return nil, err
	}
	if err := c.request(remote, newMsg(msgChannelRequest).uint32(remote).str("exec").bool(true).str(cmd)); err != nil {
		if err == errRequestFailed {
			return nil, errors.New("ssh: сервер не выполняет команды (exec)")
		}
		return nil, err
	}
	out, status, err := c.collect(local, remote, 0)
	if err != nil {
		return out, err
	}
	if status != 0 {
		return out, &ExitError{Status: status}
	}
	return out, nil
}

// Shell opens an interactive shell (for devices that do not support exec),
// types the commands and collects everything printed until the shell
// closes or prints nothing for idle.
func (c *Client) Shell(ctx context.Context, cmds []string, idle time.Duration) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if dl, ok := ctx.Deadline(); ok {
		c.t.conn.SetDeadline(dl)
	}
	local, remote, err := c.channel()
	if err != nil {
		return nil, err
	}
	pty := newMsg(msgChannelRequest).uint32(remote).str("pty-req").bool(true).str("dumb").uint32(250).uint32(5000).uint32(0).uint32(0).str("\x00")
	if err := c.request(remote, pty); err != nil && err != errRequestFailed {
		return nil, err
	}
	if err := c.request(remote, newMsg(msgChannelRequest).uint32(remote).str("shell").bool(true)); err != nil {
		return nil, err
	}
	var input bytes.Buffer
	for _, s := range cmds {
		input.WriteString(s + "\n")
	}
	if err := c.t.writePacket(newMsg(msgChannelData).uint32(remote).string(input.Bytes()).b); err != nil {
		return nil, err
	}
	out, _, err := c.collect(local, remote, idle)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() && idle > 0 && len(out) > 0 {
		// idle timeout: the device keeps the shell open
		return out, nil
	}
	return out, err
}

// collect reads channel data until the channel closes. With idle > 0 a
// read deadline is applied between packets.
func (c *Client) collect(local, remote uint32, idle time.Duration) ([]byte, uint32, error) {
	var out, errOut bytes.Buffer
	var status uint32
	consumed := 0
	hardDL := time.Time{}
	for {
		if idle > 0 {
			d := time.Now().Add(idle)
			c.t.conn.SetReadDeadline(d)
		}
		p, err := c.t.readMsg()
		if err != nil {
			if idle > 0 {
				c.t.conn.SetReadDeadline(hardDL)
			}
			return append(out.Bytes(), errOut.Bytes()...), status, err
		}
		r := &reader{b: p[1:]}
		if p[0] >= msgChannelWindow && p[0] <= msgChannelFailure {
			// messages of another channel (there is only one open) are ignored
			if ch := (&reader{b: p[1:]}).uint32(); ch != local {
				continue
			}
		}
		switch p[0] {
		case msgChannelData:
			r.uint32()
			d := r.string()
			out.Write(d)
			consumed += len(d)
		case msgChannelExtData:
			r.uint32()
			r.uint32()
			d := r.string()
			errOut.Write(d)
			consumed += len(d)
		case msgChannelRequest:
			r.uint32()
			name := r.str()
			want := r.bool()
			if name == "exit-status" {
				status = r.uint32()
			}
			if want {
				if err := c.t.writePacket(newMsg(msgChannelFailure).uint32(remote).b); err != nil {
					return nil, 0, err
				}
			}
		case msgChannelEOF, msgChannelWindow, msgChannelSuccess, msgChannelFailure:
		case msgChannelClose:
			c.t.writePacket(newMsg(msgChannelClose).uint32(remote).b)
			if out.Len() > 0 && errOut.Len() > 0 && !bytes.HasSuffix(out.Bytes(), []byte("\n")) {
				out.WriteByte('\n')
			}
			return append(out.Bytes(), errOut.Bytes()...), status, nil
		default:
			if err := c.handleOther(p); err != nil {
				return nil, 0, err
			}
		}
		if out.Len()+errOut.Len() > 32<<20 {
			return nil, 0, errors.New("ssh: слишком большой вывод команды")
		}
		if consumed > 1<<20 {
			if err := c.t.writePacket(newMsg(msgChannelWindow).uint32(remote).uint32(uint32(consumed)).b); err != nil {
				return nil, 0, err
			}
			consumed = 0
		}
	}
}
