//go:build !windows

package winapi

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	ttlFromRe  = regexp.MustCompile(`(?i)from ([0-9.]+)[^:]*:? .*(time to live exceeded|ttl exceeded)`)
	replyRe    = regexp.MustCompile(`bytes from ([0-9.]+)`)
	unreachRe  = regexp.MustCompile(`(?i)from ([0-9.]+)[^:]*:? .*unreachable`)
	pingTimeRe = regexp.MustCompile(`time[=<]([0-9.]+)\s*ms`)
)

// PingTTL uses the system ping utility with a limited TTL.
func PingTTL(dst, src net.IP, ttl int, timeout time.Duration) (net.IP, time.Duration, bool, error) {
	sec := int(timeout.Seconds())
	if sec < 1 {
		sec = 1
	}
	args := []string{"-n", "-c", "1", "-W", strconv.Itoa(sec), "-t", strconv.Itoa(ttl)}
	if src != nil {
		args = append(args, "-I", src.String())
	}
	args = append(args, dst.String())
	ctx, cancel := context.WithTimeout(context.Background(), timeout+2*time.Second)
	defer cancel()
	start := time.Now()
	out, _ := exec.CommandContext(ctx, "ping", args...).CombinedOutput()
	s := string(out)
	rtt := time.Since(start)
	if m := pingTimeRe.FindStringSubmatch(s); m != nil {
		f, _ := strconv.ParseFloat(m[1], 64)
		rtt = time.Duration(f * float64(time.Millisecond))
	}
	if m := replyRe.FindStringSubmatch(s); m != nil {
		return net.ParseIP(m[1]), rtt, true, nil
	}
	if m := ttlFromRe.FindStringSubmatch(s); m != nil {
		return net.ParseIP(m[1]), rtt, false, nil
	}
	if m := unreachRe.FindStringSubmatch(s); m != nil {
		return net.ParseIP(m[1]), rtt, false, errors.New("узел назначения недоступен")
	}
	return nil, 0, false, errors.New("нет ответа")
}

// DefaultGateway reads the default route from /proc/net/route (Linux).
func DefaultGateway(dst net.IP) (net.IP, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 8 || fl[1] != "00000000" || fl[7] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(fl[2])
		if err != nil || len(b) != 4 {
			continue
		}
		// /proc/net/route prints the address as a little endian number
		return net.IPv4(b[3], b[2], b[1], b[0]), nil
	}
	return nil, errors.New("шлюз по умолчанию не найден")
}
