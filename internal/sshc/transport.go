package sshc

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"strings"
)

const maxPacket = 256 << 10

var (
	cipherAlgos = []string{"aes128-ctr", "aes256-ctr", "aes192-ctr"}
	macAlgos    = []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-512", "hmac-sha1-etm@openssh.com", "hmac-sha1"}
)

func cipherKeyLen(algo string) int {
	switch algo {
	case "aes256-ctr":
		return 32
	case "aes192-ctr":
		return 24
	}
	return 16
}

func macHash(algo string) (func() hash.Hash, int) {
	switch strings.TrimSuffix(algo, "-etm@openssh.com") {
	case "hmac-sha2-512":
		return sha512.New, 64
	case "hmac-sha1":
		return sha1.New, 20
	}
	return sha256.New, 32
}

// direction holds the keys of one direction of the connection.
type direction struct {
	stream cipher.Stream
	mac    hash.Hash
	etm    bool
	seq    uint32
}

func newDirection(cipherAlgo, macAlgo string, iv, key, macKey []byte) (*direction, error) {
	blk, err := aes.NewCipher(key[:cipherKeyLen(cipherAlgo)])
	if err != nil {
		return nil, err
	}
	h, n := macHash(macAlgo)
	return &direction{
		stream: cipher.NewCTR(blk, iv[:aes.BlockSize]),
		mac:    hmac.New(h, macKey[:n]),
		etm:    strings.HasSuffix(macAlgo, "-etm@openssh.com"),
	}, nil
}

func macKeyLen(algo string) int { _, n := macHash(algo); return n }

// transport is the SSH binary packet protocol over a connection.
type transport struct {
	conn net.Conn
	br   *bufio.Reader
	in   *direction // nil until NEWKEYS
	out  *direction
	// sequence numbers count from the first packet, also before NEWKEYS
	inSeq, outSeq uint32
	// pending keys, activated by NEWKEYS
	nextIn, nextOut *direction
	// strict key exchange (kex-strict-*-v00@openssh.com, the Terrapin
	// countermeasure, CVE-2023-48795): while strictKex is set (the initial
	// key exchange of a strict server) any message that is not part of the
	// exchange is an error. skipped counts the messages readMsg skipped, so
	// the handshake can tell whether something came before KEXINIT.
	strictKex bool
	skipped   int
}

func newTransport(c net.Conn) *transport {
	return &transport{conn: c, br: bufio.NewReaderSize(c, 64<<10)}
}

func (t *transport) writePacket(payload []byte) error {
	bs := 8
	if t.out != nil {
		bs = aes.BlockSize
	}
	etm := t.out != nil && t.out.etm
	// with -etm the 4-byte length is not encrypted and does not count
	// towards the block alignment
	head := 5
	if etm {
		head = 1
	}
	pad := bs - (head+len(payload))%bs
	if pad < 4 {
		pad += bs
	}
	pkt := make([]byte, 5+len(payload)+pad)
	binary.BigEndian.PutUint32(pkt, uint32(1+len(payload)+pad))
	pkt[4] = byte(pad)
	copy(pkt[5:], payload)
	if _, err := rand.Read(pkt[5+len(payload):]); err != nil {
		return err
	}
	if t.out != nil {
		var seq [4]byte
		binary.BigEndian.PutUint32(seq[:], t.outSeq)
		t.out.mac.Reset()
		t.out.mac.Write(seq[:])
		if etm {
			t.out.stream.XORKeyStream(pkt[4:], pkt[4:])
			t.out.mac.Write(pkt)
		} else {
			t.out.mac.Write(pkt)
			t.out.stream.XORKeyStream(pkt, pkt)
		}
		pkt = t.out.mac.Sum(pkt)
	}
	t.outSeq++
	_, err := t.conn.Write(pkt)
	return err
}

func (t *transport) readPacket() ([]byte, error) {
	d := t.in
	var first [16]byte
	if d == nil || !d.etm {
		n := 8
		if d != nil {
			n = aes.BlockSize
		}
		if _, err := io.ReadFull(t.br, first[:n]); err != nil {
			return nil, err
		}
		if d != nil {
			d.stream.XORKeyStream(first[:n], first[:n])
		}
		length := binary.BigEndian.Uint32(first[:4])
		if length < 5 || length > maxPacket || (length+4)%uint32(n) != 0 {
			return nil, fmt.Errorf("ssh: неверная длина пакета %d", length)
		}
		pkt := make([]byte, 4+length)
		copy(pkt, first[:n])
		if _, err := io.ReadFull(t.br, pkt[n:]); err != nil {
			return nil, err
		}
		if d != nil {
			d.stream.XORKeyStream(pkt[n:], pkt[n:])
			mac := make([]byte, d.mac.Size())
			if _, err := io.ReadFull(t.br, mac); err != nil {
				return nil, err
			}
			var seq [4]byte
			binary.BigEndian.PutUint32(seq[:], t.inSeq)
			d.mac.Reset()
			d.mac.Write(seq[:])
			d.mac.Write(pkt)
			if subtle.ConstantTimeCompare(d.mac.Sum(nil), mac) != 1 {
				return nil, errors.New("ssh: ошибка проверки целостности (MAC)")
			}
		}
		t.inSeq++
		return payloadOf(pkt)
	}
	// encrypt-then-MAC: plain length, MAC over the encrypted packet
	if _, err := io.ReadFull(t.br, first[:4]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(first[:4])
	if length < 5 || length > maxPacket || length%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ssh: неверная длина пакета %d", length)
	}
	pkt := make([]byte, 4+length)
	copy(pkt, first[:4])
	if _, err := io.ReadFull(t.br, pkt[4:]); err != nil {
		return nil, err
	}
	mac := make([]byte, d.mac.Size())
	if _, err := io.ReadFull(t.br, mac); err != nil {
		return nil, err
	}
	var seq [4]byte
	binary.BigEndian.PutUint32(seq[:], t.inSeq)
	d.mac.Reset()
	d.mac.Write(seq[:])
	d.mac.Write(pkt)
	if subtle.ConstantTimeCompare(d.mac.Sum(nil), mac) != 1 {
		return nil, errors.New("ssh: ошибка проверки целостности (MAC)")
	}
	d.stream.XORKeyStream(pkt[4:], pkt[4:])
	t.inSeq++
	return payloadOf(pkt)
}

func payloadOf(pkt []byte) ([]byte, error) {
	pad := int(pkt[4])
	if pad < 4 || 5+pad > len(pkt) { // RFC 4253 6: at least 4 bytes of padding
		return nil, errors.New("ssh: неверное выравнивание пакета")
	}
	p := pkt[5 : len(pkt)-pad]
	if len(p) == 0 {
		return nil, errShort
	}
	return p, nil
}

// readMsg returns the next message, skipping IGNORE/DEBUG and turning
// DISCONNECT into an error.
func (t *transport) readMsg() ([]byte, error) {
	for {
		p, err := t.readPacket()
		if err != nil {
			return nil, err
		}
		switch p[0] {
		case msgIgnore, msgDebug, msgUnimplemented, msgExtInfo:
			if t.strictKex {
				return nil, fmt.Errorf("ssh: сообщение %d во время строгого обмена ключами (возможна атака Terrapin)", p[0])
			}
			t.skipped++
			continue
		case msgDisconnect:
			r := &reader{b: p[1:]}
			code := r.uint32()
			desc := r.str()
			return nil, &DisconnectError{Code: code, Msg: desc}
		}
		return p, nil
	}
}

// DisconnectError is a DISCONNECT message from the server.
type DisconnectError struct {
	Code uint32
	Msg  string
}

func (e *DisconnectError) Error() string {
	if e.Code == 14 { // NO_MORE_AUTH_METHODS_AVAILABLE
		return "неверный логин или пароль"
	}
	if e.Msg != "" {
		return "сервер разорвал соединение: " + e.Msg
	}
	return fmt.Sprintf("сервер разорвал соединение (код %d)", e.Code)
}

// deriveKey implements RFC 4253 7.2 key derivation.
func deriveKey(h func() hash.Hash, k, H, sessionID []byte, letter byte, n int) []byte {
	d := h()
	d.Write(k)
	d.Write(H)
	d.Write([]byte{letter})
	d.Write(sessionID)
	out := d.Sum(nil)
	for len(out) < n {
		d = h()
		d.Write(k)
		d.Write(H)
		d.Write(out)
		out = d.Sum(out)
	}
	return out[:n]
}
