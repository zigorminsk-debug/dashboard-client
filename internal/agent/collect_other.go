//go:build !windows

package agent

import (
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// collectHeavy on Linux: ОС, железо и топ процессов по данным /proc и sysfs
// (1.0.192 — полноценный агент для Linux-серверов, включая Rocky Linux 9.2
// с Vinchin Backup & Recovery; остальное — Windows-only и остаётся пустым).
func collectHeavy() *heavyData {
	h := &heavyData{OS: runtime.GOOS + "/" + runtime.GOARCH}
	h.OS = osRelease("PRETTY_NAME")
	if h.OS == "" {
		h.OS = runtime.GOOS + "/" + runtime.GOARCH
	}
	h.OSVersion = "ядро " + readFileTrim("/proc/sys/kernel/osrelease")
	// железо: DMI (на Rocky с Vinchin — вендор и модель платформы сервера)
	h.Manufacturer = readFileTrim("/sys/class/dmi/id/sys_vendor")
	h.Model = readFileTrim("/sys/class/dmi/id/product_name")
	h.Serial = readFileTrim("/sys/class/dmi/id/product_serial")
	h.CPUName = cpuModel()
	h.TopProcs = topProcsMem(8)
	if len(h.TopProcs) == 0 {
		h.Errors = append(h.Errors, "не удалось прочитать /proc — контейнер без /proc?")
	}
	return h
}

// osRelease возвращает значение ключа из /etc/os-release (PRETTY_NAME и др.).
func osRelease(key string) string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, key+"="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

func readFileTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// cpuModel: «model name» первого процессора из /proc/cpuinfo (x86_64); на
// ARM — «Hardware» или «Model» из /proc/device-tree/model.
func cpuModel() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "model name"); ok {
				if v2, ok2 := strings.CutPrefix(v, ":"); ok2 {
					return strings.TrimSpace(v2)
				}
			}
		}
	}
	if m := readFileTrim("/proc/device-tree/model"); m != "" {
		return strings.ReplaceAll(m, "\x00", "")
	}
	return ""
}

// topProcsMem: процессы с наибольшей памятью (top по RSS, МБ) — на сервере с
// Vinchin в списке видны его службы (vnode, vmaidd и т.п.).
func topProcsMem(n int) []report.Process {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	type pr struct {
		name string
		mb   float64
	}
	var ps []pr
	page := float64(os.Getpagesize())
	for _, e := range ents {
		if !e.IsDir() || !isDigits(e.Name()) {
			continue
		}
		p := "/proc/" + e.Name()
		b, err := os.ReadFile(p + "/statm")
		if err != nil {
			continue
		}
		f := strings.Fields(string(b))
		if len(f) < 2 {
			continue
		}
		rss, _ := strconv.ParseFloat(f[1], 64)
		if rss*page < 32<<20 { // меньше 32 МБ не интересно
			continue
		}
		name := readFileTrim(p + "/comm")
		if name == "" {
			continue
		}
		ps = append(ps, pr{name: name, mb: rss * page / (1 << 20)})
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].mb > ps[j].mb })
	if len(ps) > n {
		ps = ps[:n]
	}
	out := make([]report.Process, 0, len(ps))
	for _, p := range ps {
		out = append(out, report.Process{Name: p.name, MemMB: p.mb})
	}
	return out
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

