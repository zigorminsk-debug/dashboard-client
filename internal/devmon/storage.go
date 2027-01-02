package devmon

import (
	"sort"
	"strconv"
	"strings"
)

// hrStorageType values (HOST-RESOURCES-TYPES, 1.3.6.1.2.1.25.2.1.N):
// 1 other, 2 RAM, 3 virtual memory, 4 fixed disk, 5 removable disk,
// 6 floppy, 7 compact disc, 8 RAM disk, 9 flash memory, 10 network disk.
const hrStorageTypePrefix = "1.3.6.1.2.1.25.2.1."

// Storage kinds returned by StorageKind.
const (
	StorageRAM  = "ram"  // physical memory: used for the memory metric
	StorageDisk = "disk" // space that can run out: alert when it is nearly full
)

// StorageKind classifies one hrStorage row. Virtual memory, swap, memory
// buffers, caches, optical discs and the like return "": they are shown
// but never raise «storage is full» alerts (a Linux NAS reports «Cached
// memory» and «Memory buffers» almost 100% used all the time).
// typeOID may be empty (an older agent or a device without hrStorageType):
// then the description decides.
func StorageKind(typeOID, descr string) string {
	t := strings.TrimPrefix(strings.TrimSpace(typeOID), ".")
	d := strings.ToLower(strings.TrimSpace(descr))
	aux := hasWord(d, "virtual", "swap", "buffer", "buffers", "cache", "cached", "shared", "kernel")
	if strings.HasPrefix(t, hrStorageTypePrefix) {
		switch strings.TrimPrefix(t, hrStorageTypePrefix) {
		case "2":
			if aux {
				return ""
			}
			return StorageRAM
		case "4", "9", "10":
			return StorageDisk
		default:
			return ""
		}
	}
	if aux {
		return ""
	}
	if hasWord(d, "ram", "memory", "mem") {
		return StorageRAM
	}
	if d == "" {
		return ""
	}
	return StorageDisk
}

// hasWord reports whether s contains one of words as a separate word
// («ram» matches «main ram», not «/program»).
func hasWord(s string, words ...string) bool {
	f := strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r >= 'а' && r <= 'я' || r == 'ё')
	})
	for _, x := range f {
		for _, w := range words {
			if x == w {
				return true
			}
		}
	}
	return false
}

// StorageAlertKey is a stable alert key suffix for a storage row: the same
// partition keeps its key whatever order the device lists its rows in.
func StorageAlertKey(descr string) string {
	d := strings.ToLower(strings.TrimSpace(descr))
	var b strings.Builder
	for _, r := range d {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r >= 'а' && r <= 'я' || r == 'ё' || r == '/' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
			b.WriteByte('_')
		}
		if b.Len() >= 80 {
			break
		}
	}
	if b.Len() == 0 {
		return "unnamed"
	}
	return b.String()
}

// sortIndexes sorts SNMP table indexes numerically («2» before «10»).
func sortIndexes(keys []string) {
	sort.Slice(keys, func(i, j int) bool {
		a, ea := strconv.Atoi(keys[i])
		b, eb := strconv.Atoi(keys[j])
		if ea == nil && eb == nil {
			return a < b
		}
		return keys[i] < keys[j]
	})
}

// SortIndexes is sortIndexes for other packages (the Zentrix CSL SNMP poller).
func SortIndexes(keys []string) { sortIndexes(keys) }

// IsLinuxMemoryCache: net-snmp rows «Memory buffers» and «Cached memory».
// Their bytes are inside «Physical memory» used but are freed on demand.
func IsLinuxMemoryCache(descr string) bool {
	d := strings.ToLower(strings.TrimSpace(descr))
	return d == "memory buffers" || d == "cached memory"
}
