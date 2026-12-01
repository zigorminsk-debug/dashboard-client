//go:build windows

package winapi

import (
	"errors"
	"syscall"
	"unsafe"
)

var (
	netapi32 = syscall.NewLazyDLL("netapi32.dll")

	procGetNamedSecurityInfoW       = advapi32.NewProc("GetNamedSecurityInfoW")
	procSetNamedSecurityInfoW       = advapi32.NewProc("SetNamedSecurityInfoW")
	procTreeResetNamedSecurityInfoW = advapi32.NewProc("TreeResetNamedSecurityInfoW")
	procSDToSDDL                    = advapi32.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
	procSDDLToSD                    = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl   = advapi32.NewProc("GetSecurityDescriptorDacl")
	procGetSecurityDescriptorOwner  = advapi32.NewProc("GetSecurityDescriptorOwner")
	procNetUserGetLocalGroups       = netapi32.NewProc("NetUserGetLocalGroups")
)

const (
	seFileObject        = 1
	ownerSecurityInfo   = 0x1
	daclSecurityInfo    = 0x4
	protectedDaclInfo   = 0x80000000
	sddlRevision1       = 1
	progressInvokeNever = 1
	fileAttrReparse     = 0x400
)

// FileSDDL returns the owner and the DACL of a file or folder as SDDL.
func FileSDDL(path string) (string, error) {
	var sd uintptr
	r, _, _ := procGetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(u16(path))), seFileObject, ownerSecurityInfo|daclSecurityInfo,
		0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		return "", syscall.Errno(r)
	}
	defer procLocalFree.Call(sd)
	var str *uint16
	r, _, err := procSDToSDDL.Call(sd, sddlRevision1, ownerSecurityInfo|daclSecurityInfo, uintptr(unsafe.Pointer(&str)), 0)
	if r == 0 {
		return "", err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(str)))
	return utf16z(str), nil
}

type lockSD struct{ sd, owner, dacl uintptr }

func newLockSD() (*lockSD, error) {
	l := &lockSD{}
	r, _, err := procSDDLToSD.Call(uintptr(unsafe.Pointer(u16(LockDirSDDL))), sddlRevision1, uintptr(unsafe.Pointer(&l.sd)), 0)
	if r == 0 {
		return nil, err
	}
	var present, defaulted int32
	if r, _, err := procGetSecurityDescriptorDacl.Call(l.sd, uintptr(unsafe.Pointer(&present)), uintptr(unsafe.Pointer(&l.dacl)), uintptr(unsafe.Pointer(&defaulted))); r == 0 || present == 0 {
		l.free()
		return nil, errors.New("GetSecurityDescriptorDacl: " + err.Error())
	}
	if r, _, err := procGetSecurityDescriptorOwner.Call(l.sd, uintptr(unsafe.Pointer(&l.owner)), uintptr(unsafe.Pointer(&defaulted))); r == 0 {
		l.free()
		return nil, errors.New("GetSecurityDescriptorOwner: " + err.Error())
	}
	return l, nil
}

func (l *lockSD) free() { procLocalFree.Call(l.sd) }

// LockDir sets LockDirSDDL on the folder itself: from this moment users can
// no longer create files in it. Owners of existing entries keep their rights
// until LockDirTree.
func LockDir(path string) error {
	l, err := newLockSD()
	if err != nil {
		return err
	}
	defer l.free()
	r, _, _ := procSetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(u16(path))), seFileObject, daclSecurityInfo|protectedDaclInfo, 0, 0, l.dacl, 0)
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// LockDirTree sets LockDirSDDL on the folder and resets everything inside:
// owner Administrators, only inherited entries (SYSTEM, Administrators).
// Remove reparse points inside first (IsReparsePoint): they must not be followed.
func LockDirTree(path string) error {
	l, err := newLockSD()
	if err != nil {
		return err
	}
	defer l.free()
	r, _, _ := procTreeResetNamedSecurityInfoW.Call(uintptr(unsafe.Pointer(u16(path))), seFileObject,
		ownerSecurityInfo|daclSecurityInfo|protectedDaclInfo, l.owner, 0, l.dacl, 0, 0 /* KeepExplicit = FALSE */, 0, progressInvokeNever, 0)
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// IsReparsePoint: a symbolic link or a junction (not followed when cleaning).
func IsReparsePoint(path string) bool {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	a, err := syscall.GetFileAttributes(p)
	return err == nil && a&fileAttrReparse != 0
}

// AccountName returns DOMAIN\name of a SID ("" when unknown).
func AccountName(sid string) string {
	s, err := syscall.StringToSid(sid)
	if err != nil {
		return ""
	}
	acc, dom, _, err := s.LookupAccount("")
	if err != nil {
		return ""
	}
	if dom != "" {
		return dom + `\` + acc
	}
	return acc
}

// IsLocalAdmin tells whether the user with this SID is a member of the local
// Administrators group (also through domain groups). known=false when this
// cannot be determined (a group, a deleted account, no domain controller).
func IsLocalAdmin(sid string) (admin, known bool) {
	switch sid {
	case "BA", "SY", "S-1-5-18", "S-1-5-32-544":
		return true, true
	}
	s, err := syscall.StringToSid(sid)
	if err != nil {
		return false, false
	}
	acc, dom, typ, err := s.LookupAccount("")
	if err != nil || typ != syscall.SidTypeUser {
		return false, false
	}
	var buf *byte
	var read, total uint32
	const lgIncludeIndirect = 1
	r, _, _ := procNetUserGetLocalGroups.Call(0, uintptr(unsafe.Pointer(u16(dom+`\`+acc))), 0, lgIncludeIndirect,
		uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)))
	if buf != nil {
		defer syscall.NetApiBufferFree(buf)
	}
	if r != 0 || read != total {
		return false, false
	}
	names := unsafe.Slice((**uint16)(unsafe.Pointer(buf)), read)
	for _, n := range names {
		g, _, _, err := syscall.LookupSID("", utf16z(n))
		if err != nil {
			continue
		}
		if gs, err := g.String(); err == nil && gs == "S-1-5-32-544" {
			return true, true
		}
	}
	return false, true
}

// utf16z reads a NUL-terminated UTF-16 string returned by Windows.
func utf16z(p *uint16) string {
	if p == nil {
		return ""
	}
	var s []uint16
	for ptr := unsafe.Pointer(p); ; ptr = unsafe.Add(ptr, 2) {
		c := *(*uint16)(ptr)
		if c == 0 {
			break
		}
		s = append(s, c)
	}
	return syscall.UTF16ToString(s)
}
