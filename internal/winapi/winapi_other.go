//go:build !windows

// Package winapi: non-Windows fallbacks so the project can be built and
// tested on Linux/macOS (development, CI unit tests, UI preview).
package winapi

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Supported reports whether the native Windows implementation is available.
const Supported = false

const (
	MbOK            = 0
	MbIconError     = 0x10
	MbIconWarning   = 0x30
	MbIconInfo      = 0x40
	MbTopMost       = 0x40000
	MbSetForeground = 0x10000

	HKEY_CURRENT_USER  = uintptr(0x80000001)
	HKEY_LOCAL_MACHINE = uintptr(0x80000002)
	HKEY_USERS         = uintptr(0x80000003)

	NotifyInfo    = 1
	NotifyWarning = 2
	NotifyError   = 3
)

var errUnsupported = errors.New("не поддерживается на этой ОС")

func SingleInstance(name string) bool { return true }

// ToANSI: UTF-8 as is outside Windows.
func ToANSI(s string) []byte { return []byte(s) }

func MessageBox(title, text string, flags uint32) { fmt.Fprintf(os.Stderr, "[%s] %s\n", title, text) }

func ShellExecute(verb, file, args, dir string, show int) error {
	return exec.Command(file, strings.Fields(args)...).Start()
}

func OpenURL(url string) error { return exec.Command("xdg-open", url).Start() }

func IsAdmin() bool    { return os.Geteuid() == 0 }
func HasConsole() bool { return true }
func Beep(freq, ms int) {
	fmt.Fprint(os.Stderr, "\a")
}
func PlayWav(data []byte) { fmt.Fprint(os.Stderr, "\a") }

func RegSetString(root uintptr, path, name, value string) error { return errUnsupported }
func RegDeleteValue(root uintptr, path, name string) error      { return nil }
func RegGetString(root uintptr, path, name string) (string, error) {
	return "", errUnsupported
}
func RegKeyExists(root uintptr, path string) bool   { return false }
func RegSubKeys(root uintptr, path string) []string { return nil }

func Protect(plain []byte) ([]byte, error) { return append([]byte(nil), plain...), nil }
func Unprotect(enc []byte) ([]byte, error) { return append([]byte(nil), enc...), nil }

var rttRe = regexp.MustCompile(`time[=<]([0-9.]+)\s*ms`)

// Ping uses the system ping utility.
func Ping(dst, src net.IP, timeout time.Duration) (time.Duration, error) {
	sec := int(timeout.Seconds())
	if sec < 1 {
		sec = 1
	}
	args := []string{"-c", "1", "-W", strconv.Itoa(sec)}
	if src != nil {
		args = append(args, "-I", src.String())
	}
	args = append(args, dst.String())
	ctx, cancel := context.WithTimeout(context.Background(), timeout+2*time.Second)
	defer cancel()
	start := time.Now()
	out, err := exec.CommandContext(ctx, "ping", args...).CombinedOutput()
	if err != nil {
		return 0, errors.New("нет ответа")
	}
	if m := rttRe.FindSubmatch(out); m != nil {
		f, _ := strconv.ParseFloat(string(m[1]), 64)
		return time.Duration(f * float64(time.Millisecond)), nil
	}
	return time.Since(start), nil
}

// CPUTimes reads /proc/stat (Linux).
func CPUTimes() (idle, kernel, user uint64, err error) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if sc.Scan() {
		fs := strings.Fields(sc.Text())
		var v []uint64
		for _, s := range fs[1:] {
			n, _ := strconv.ParseUint(s, 10, 64)
			v = append(v, n)
		}
		if len(v) >= 5 {
			idle = v[3] + v[4]
			var total uint64
			for _, n := range v {
				total += n
			}
			// kernel time on Windows includes idle time
			return idle, total - v[0] - v[1] + idle - (v[3] + v[4]), v[0] + v[1], nil
		}
	}
	return 0, 0, 0, errUnsupported
}

// Memory reads /proc/meminfo (Linux).
func Memory() (total, avail uint64, err error) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 2 {
			continue
		}
		n, _ := strconv.ParseUint(fs[1], 10, 64)
		switch fs[0] {
		case "MemTotal:":
			total = n * 1024
		case "MemAvailable:":
			avail = n * 1024
		}
	}
	return total, avail, nil
}

func Uptime() time.Duration {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	return time.Duration(f * float64(time.Second))
}

type Volume struct {
	Mount string
	Label string
	FS    string
	Total uint64
	Free  uint64
}

func FixedVolumes() []Volume {
	// 1.0.192: все реальные файловые системы (раньше только «/») — агент на
	// Rocky Linux с Vinchin видит /var/backup и смонтированные хранилища.
	f, err := os.Open("/proc/mounts")
	if err != nil {
		var st syscall.Statfs_t
		if err := syscall.Statfs("/", &st); err != nil {
			return nil
		}
		return []Volume{{Mount: "/", FS: "unix", Total: st.Blocks * uint64(st.Bsize), Free: st.Bavail * uint64(st.Bsize)}}
	}
	defer f.Close()
	// типы ФС, для которых имеет смысл место (без tmpfs/proc/overlay и пр.)
	keepFS := map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true,
		"zfs": true, "f2fs": true, "jfs": true, "reiserfs": true, "ntfs": true, "ntfs3": true,
		"vfat": true, "exfat": true, "nfs": true, "nfs4": true, "cifs": true, "fuse.glusterfs": true,
		"fuse.cephfs": true, "ceph": true, "lustre": true, "gfs2": true, "ocfs2": true}
	skipDev := map[string]bool{"tmpfs": true, "devtmpfs": true, "udev": true, "none": true, "overlay": true}
	skipMount := map[string]bool{"/proc": true, "/sys": true, "/dev": true, "/run": true,
		"/boot/efi": true, "/tmp": true, "/snap": true, "/var/lib/docker": true}
	// приоритет длинных точек монтирования: перекрытия (bind) убираются
	seen := map[string]bool{} // device: игнорируем повторные монтирования того же раздела
	var out []Volume
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 3 || skipDev[fs[0]] || !keepFS[fs[2]] || skipMount[fs[1]] || strings.HasPrefix(fs[1], "/snap/") {
			continue
		}
		if seen[fs[0]] {
			continue
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(fs[1], &st); err != nil || st.Blocks == 0 {
			continue
		}
		seen[fs[0]] = true
		out = append(out, Volume{Mount: fs[1], FS: fs[2], Total: st.Blocks * uint64(st.Bsize), Free: st.Bavail * uint64(st.Bsize)})
	}
	if len(out) == 0 {
		var st syscall.Statfs_t
		if err := syscall.Statfs("/", &st); err != nil {
			return nil
		}
		out = []Volume{{Mount: "/", FS: "unix", Total: st.Blocks * uint64(st.Bsize), Free: st.Bavail * uint64(st.Bsize)}}
	}
	return out
}

// ---- tray stub

type MenuItem struct {
	ID        int
	Title     string
	Checked   bool
	Disabled  bool
	Default   bool
	Separator bool
}

type Tray struct {
	OnOpen       func()
	OnMenu       func(id int)
	OnExit       func()
	MenuProvider func() []MenuItem
}

func NewTray(tip string, ico []byte) *Tray { return &Tray{} }
func (t *Tray) SetIcon(ico []byte)         {}
func (t *Tray) SetTip(tip string)          {}
func (t *Tray) Notify(title, text string, kind int) {
	fmt.Fprintf(os.Stderr, "NOTIFY: %s — %s\n", title, text)
}
func (t *Tray) Remove() {}

// ---- service stubs

func InstallService(name, display, description, binPath string) error { return errUnsupported }
func StartService(name string) error                                  { return errUnsupported }
func StopService(name string) error                                   { return errUnsupported }
func RemoveService(name string) error                                 { return errUnsupported }
func ServiceState(name string) string                                 { return "not installed" }
func RunService(name string, run func(stop <-chan struct{})) error {
	return errUnsupported
}

// SystemUUID: Linux (development) — the DMI product UUID when readable.
func SystemUUID() string {
	b, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil {
		return ""
	}
	s := strings.ToUpper(strings.TrimSpace(string(b)))
	if !ValidHardwareUUID(s) {
		return ""
	}
	return s
}
