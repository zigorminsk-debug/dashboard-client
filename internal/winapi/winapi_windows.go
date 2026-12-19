//go:build windows

// Package winapi contains thin, dependency-free wrappers around the Win32 API
// used by Zentrix CSL (tray icon, notifications, sound, ICMP, registry, DPAPI,
// system metrics and Windows services). Only the standard library is used.
package winapi

import (
	"errors"
	"syscall"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	winmm    = syscall.NewLazyDLL("winmm.dll")
	iphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	crypt32  = syscall.NewLazyDLL("crypt32.dll")

	procCreateMutexW           = kernel32.NewProc("CreateMutexW")
	procBeep                   = kernel32.NewProc("Beep")
	procGetModuleHandleW       = kernel32.NewProc("GetModuleHandleW")
	procGetSystemTimes         = kernel32.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx   = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64         = kernel32.NewProc("GetTickCount64")
	procGetSystemFirmwareTable = kernel32.NewProc("GetSystemFirmwareTable")
	procGetLogicalDrives       = kernel32.NewProc("GetLogicalDrives")
	procGetDriveTypeW          = kernel32.NewProc("GetDriveTypeW")
	procGetDiskFreeSpaceExW    = kernel32.NewProc("GetDiskFreeSpaceExW")
	procGetVolumeInformationW  = kernel32.NewProc("GetVolumeInformationW")
	procLocalFree              = kernel32.NewProc("LocalFree")
	procGetConsoleWindow       = kernel32.NewProc("GetConsoleWindow")
	procWideCharToMultiByte    = kernel32.NewProc("WideCharToMultiByte")

	procMessageBoxW = user32.NewProc("MessageBoxW")

	procShellExecuteW = shell32.NewProc("ShellExecuteW")
	procIsUserAnAdmin = shell32.NewProc("IsUserAnAdmin")

	procRegCreateKeyExW = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValueExW  = advapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW = advapi32.NewProc("RegDeleteValueW")

	procPlaySoundW = winmm.NewProc("PlaySoundW")

	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho2Ex = iphlpapi.NewProc("IcmpSendEcho2Ex")

	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
)

func u16(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("")
	}
	return p
}

// ToANSI converts text to the system ANSI code page (CP_ACP, e.g. 1251 on
// Russian Windows) — for files read by Inno Setup's LoadStringFromFile.
func ToANSI(s string) []byte {
	if s == "" {
		return nil
	}
	w, err := syscall.UTF16FromString(s)
	if err != nil {
		return []byte(s)
	}
	n, _, _ := procWideCharToMultiByte.Call(0, 0, uintptr(unsafe.Pointer(&w[0])), uintptr(len(w)-1), 0, 0, 0, 0)
	if n == 0 {
		return []byte(s)
	}
	buf := make([]byte, n)
	procWideCharToMultiByte.Call(0, 0, uintptr(unsafe.Pointer(&w[0])), uintptr(len(w)-1), uintptr(unsafe.Pointer(&buf[0])), n, 0, 0)
	return buf
}

func u16OrNil(s string) *uint16 {
	if s == "" {
		return nil
	}
	return u16(s)
}

// Supported reports whether the native Windows implementation is available.
const Supported = true

// ---------------------------------------------------------------- misc

// SingleInstance creates a named mutex. It returns false when another
// process already owns the mutex.
func SingleInstance(name string) bool {
	h, _, err := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(u16(name))))
	if h == 0 {
		return true // cannot decide, allow start
	}
	if errno, ok := err.(syscall.Errno); ok && errno == 183 { // ERROR_ALREADY_EXISTS
		syscall.CloseHandle(syscall.Handle(h))
		return false
	}
	return true
}

// Message box flags.
const (
	MbOK            = 0x00000000
	MbIconError     = 0x00000010
	MbIconWarning   = 0x00000030
	MbIconInfo      = 0x00000040
	MbTopMost       = 0x00040000
	MbSetForeground = 0x00010000
)

// MessageBox shows a modal message box.
func MessageBox(title, text string, flags uint32) {
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(u16(text))), uintptr(unsafe.Pointer(u16(title))), uintptr(flags|MbSetForeground))
}

// ShellExecute wraps ShellExecuteW. verb may be "open" or "runas".
func ShellExecute(verb, file, args, dir string, show int) error {
	r, _, _ := procShellExecuteW.Call(0,
		uintptr(unsafe.Pointer(u16OrNil(verb))),
		uintptr(unsafe.Pointer(u16(file))),
		uintptr(unsafe.Pointer(u16OrNil(args))),
		uintptr(unsafe.Pointer(u16OrNil(dir))),
		uintptr(show))
	if r <= 32 {
		return errors.New("ShellExecute failed: code " + itoa(int(r)))
	}
	return nil
}

// OpenURL opens a URL or file with the default handler.
func OpenURL(url string) error { return ShellExecute("open", url, "", "", 1) }

// IsAdmin reports whether the process runs elevated.
func IsAdmin() bool {
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}

// HasConsole reports whether the process is attached to a console window.
func HasConsole() bool {
	r, _, _ := procGetConsoleWindow.Call()
	return r != 0
}

// Beep plays a tone on the speaker.
func Beep(freq, ms int) { procBeep.Call(uintptr(freq), uintptr(ms)) }

var currentSound []byte // keep buffer alive while playing asynchronously

// PlayWav plays an in-memory WAV file asynchronously.
func PlayWav(data []byte) {
	const sndAsync, sndNoDefault, sndMemory = 0x0001, 0x0002, 0x0004
	if len(data) == 0 {
		return
	}
	currentSound = data
	r, _, _ := procPlaySoundW.Call(uintptr(unsafe.Pointer(&currentSound[0])), 0, sndAsync|sndNoDefault|sndMemory)
	if r == 0 {
		go Beep(1000, 400)
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// ---------------------------------------------------------------- registry

// Registry roots.
const (
	HKEY_CURRENT_USER  = uintptr(0x80000001)
	HKEY_LOCAL_MACHINE = uintptr(0x80000002)
	HKEY_USERS         = uintptr(0x80000003)
)

// RegSubKeys lists the names of the subkeys (nil when the key cannot be opened).
func RegSubKeys(root uintptr, path string) []string {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.Handle(root), u16(path), 0, syscall.KEY_READ, &h); err != nil {
		return nil
	}
	defer syscall.RegCloseKey(h)
	var out []string
	for i := uint32(0); i < 10000; i++ {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		if err := syscall.RegEnumKeyEx(h, i, &buf[0], &n, nil, nil, nil, nil); err != nil {
			break
		}
		out = append(out, syscall.UTF16ToString(buf[:n]))
	}
	return out
}

// RegSetString writes a REG_SZ value, creating the key when necessary.
func RegSetString(root uintptr, path, name, value string) error {
	var h syscall.Handle
	const keyWrite = 0x20006
	r, _, _ := procRegCreateKeyExW.Call(root, uintptr(unsafe.Pointer(u16(path))), 0, 0, 0, keyWrite, 0, uintptr(unsafe.Pointer(&h)), 0)
	if r != 0 {
		return syscall.Errno(r)
	}
	defer syscall.RegCloseKey(h)
	data, _ := syscall.UTF16FromString(value)
	r, _, _ = procRegSetValueExW.Call(uintptr(h), uintptr(unsafe.Pointer(u16(name))), 0, syscall.REG_SZ,
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)*2))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// RegDeleteValue removes a value; a missing value is not an error.
func RegDeleteValue(root uintptr, path, name string) error {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.Handle(root), u16(path), 0, 0x20006, &h); err != nil {
		return nil
	}
	defer syscall.RegCloseKey(h)
	r, _, _ := procRegDeleteValueW.Call(uintptr(h), uintptr(unsafe.Pointer(u16(name))))
	if r != 0 && r != 2 {
		return syscall.Errno(r)
	}
	return nil
}

// RegGetString reads a REG_SZ / REG_EXPAND_SZ value (or DWORD as decimal).
func RegGetString(root uintptr, path, name string) (string, error) {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.Handle(root), u16(path), 0, syscall.KEY_READ, &h); err != nil {
		return "", err
	}
	defer syscall.RegCloseKey(h)
	var typ, n uint32
	if err := syscall.RegQueryValueEx(h, u16(name), nil, &typ, nil, &n); err != nil {
		return "", err
	}
	if n == 0 {
		return "", nil
	}
	buf := make([]byte, n+2)
	if err := syscall.RegQueryValueEx(h, u16(name), nil, &typ, &buf[0], &n); err != nil {
		return "", err
	}
	switch typ {
	case syscall.REG_SZ, syscall.REG_EXPAND_SZ:
		u := (*[1 << 20]uint16)(unsafe.Pointer(&buf[0]))[: n/2 : n/2]
		return syscall.UTF16ToString(u), nil
	case syscall.REG_DWORD:
		v := *(*uint32)(unsafe.Pointer(&buf[0]))
		return itoa(int(v)), nil
	}
	return "", errors.New("unsupported registry value type")
}

// RegKeyExists reports whether a registry key exists.
func RegKeyExists(root uintptr, path string) bool {
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(syscall.Handle(root), u16(path), 0, syscall.KEY_READ, &h); err != nil {
		return false
	}
	syscall.RegCloseKey(h)
	return true
}

// ---------------------------------------------------------------- DPAPI

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func newBlob(d []byte) *dataBlob {
	if len(d) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{cbData: uint32(len(d)), pbData: &d[0]}
}

func (b *dataBlob) bytes() []byte {
	if b.cbData == 0 {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, (*[1 << 30]byte)(unsafe.Pointer(b.pbData))[:b.cbData:b.cbData])
	return out
}

// Protect encrypts data for the current Windows user (DPAPI).
func Protect(plain []byte) ([]byte, error) {
	var out dataBlob
	const uiForbidden = 0x1
	r, _, err := procCryptProtectData.Call(uintptr(unsafe.Pointer(newBlob(plain))), 0, 0, 0, 0, uiForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return out.bytes(), nil
}

// Unprotect decrypts DPAPI-protected data.
func Unprotect(enc []byte) ([]byte, error) {
	var out dataBlob
	const uiForbidden = 0x1
	r, _, err := procCryptUnprotectData.Call(uintptr(unsafe.Pointer(newBlob(enc))), 0, 0, 0, 0, uiForbidden, uintptr(unsafe.Pointer(&out)))
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return out.bytes(), nil
}

// SystemUUID returns the SMBIOS system UUID (motherboard / VM BIOS UUID) or
// "" when unavailable or a placeholder.
func SystemUUID() string {
	const rsmb = 0x52534D42 // 'RSMB'
	if procGetSystemFirmwareTable.Find() != nil {
		return ""
	}
	n, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, 0, 0)
	if n == 0 || n > 1<<20 {
		return ""
	}
	buf := make([]byte, n)
	r, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, uintptr(unsafe.Pointer(&buf[0])), n)
	if r == 0 || r > n {
		return ""
	}
	return ParseSMBIOSUUID(buf[:r])
}
