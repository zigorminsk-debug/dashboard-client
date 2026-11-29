// Package sshc is a minimal SSH-2 client (RFC 4253/4252/4254) built on the
// Go standard library only: enough to log in to a router with a password and
// run commands (MikroTik /export, Keenetic show running-config).
//
// Supported: curve25519-sha256, ecdh-sha2-nistp256/384,
// diffie-hellman-group14-sha256/sha1 key exchange; ssh-ed25519, ecdsa,
// rsa-sha2-256/512 and ssh-rsa host keys; aes128/192/256-ctr with
// hmac-sha2-256/512 or hmac-sha1 (plain and -etm@openssh.com).
package sshc

import (
	"encoding/binary"
	"errors"
	"math/big"
)

// SSH message numbers.
const (
	msgDisconnect     = 1
	msgIgnore         = 2
	msgUnimplemented  = 3
	msgDebug          = 4
	msgServiceRequest = 5
	msgServiceAccept  = 6
	msgExtInfo        = 7
	msgKexInit        = 20
	msgNewKeys        = 21
	msgKexReply30     = 30 // KEXDH_INIT / KEX_ECDH_INIT
	msgKexReply31     = 31 // KEXDH_REPLY / KEX_ECDH_REPLY

	msgUserauthRequest = 50
	msgUserauthFailure = 51
	msgUserauthSuccess = 52
	msgUserauthBanner  = 53
	msgUserauthInfoReq = 60 // keyboard-interactive INFO_REQUEST
	msgUserauthInfoRes = 61

	msgGlobalRequest  = 80
	msgRequestSuccess = 81
	msgRequestFailure = 82
	msgChannelOpen    = 90
	msgChannelOpenOK  = 91
	msgChannelOpenErr = 92
	msgChannelWindow  = 93
	msgChannelData    = 94
	msgChannelExtData = 95
	msgChannelEOF     = 96
	msgChannelClose   = 97
	msgChannelRequest = 98
	msgChannelSuccess = 99
	msgChannelFailure = 100
)

var errShort = errors.New("ssh: обрезанный пакет")

// builder assembles SSH wire-format messages.
type builder struct{ b []byte }

func newMsg(t byte) *builder { return &builder{b: []byte{t}} }

func (w *builder) byte(v byte) *builder { w.b = append(w.b, v); return w }
func (w *builder) bool(v bool) *builder {
	if v {
		return w.byte(1)
	}
	return w.byte(0)
}
func (w *builder) uint32(v uint32) *builder {
	w.b = binary.BigEndian.AppendUint32(w.b, v)
	return w
}
func (w *builder) bytes(v []byte) *builder { w.b = append(w.b, v...); return w }
func (w *builder) string(v []byte) *builder {
	w.uint32(uint32(len(v)))
	w.b = append(w.b, v...)
	return w
}
func (w *builder) str(v string) *builder { return w.string([]byte(v)) }
func (w *builder) mpint(v *big.Int) *builder {
	w.b = appendMpint(w.b, v)
	return w
}

// appendMpint encodes a non-negative integer as an SSH mpint.
func appendMpint(b []byte, v *big.Int) []byte {
	if v.Sign() == 0 {
		return binary.BigEndian.AppendUint32(b, 0)
	}
	raw := v.Bytes()
	if raw[0]&0x80 != 0 {
		raw = append([]byte{0}, raw...)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(raw)))
	return append(b, raw...)
}

// mpintBytes encodes an unsigned big-endian byte string as mpint (used for
// the X25519/ECDH shared secret).
func mpintBytes(raw []byte) []byte {
	return appendMpint(nil, new(big.Int).SetBytes(raw))
}

// reader parses SSH wire-format messages.
type reader struct {
	b   []byte
	err error
}

func (r *reader) fail() { r.err = errShort; r.b = nil }

func (r *reader) byte() byte {
	if len(r.b) < 1 {
		r.fail()
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}
func (r *reader) bool() bool { return r.byte() != 0 }
func (r *reader) uint32() uint32 {
	if len(r.b) < 4 {
		r.fail()
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}
func (r *reader) string() []byte {
	n := r.uint32()
	if r.err != nil || uint64(n) > uint64(len(r.b)) {
		r.fail()
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}
func (r *reader) str() string { return string(r.string()) }
func (r *reader) mpint() *big.Int {
	return new(big.Int).SetBytes(r.string())
}

func nameList(s []byte) []string {
	if len(s) == 0 {
		return nil
	}
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			out = append(out, string(s[start:i]))
			start = i + 1
		}
	}
	return out
}

func joinList(l []string) string {
	s := ""
	for i, v := range l {
		if i > 0 {
			s += ","
		}
		s += v
	}
	return s
}

// pick returns the first client algorithm the server also supports.
func pick(client, server []string) string {
	for _, c := range client {
		for _, s := range server {
			if c == s {
				return c
			}
		}
	}
	return ""
}
