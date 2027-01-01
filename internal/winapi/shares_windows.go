//go:build windows

package winapi

import (
	"syscall"
	"unsafe"
)

var procNetShareEnum = &lazyProc{dll: "netapi32.dll", name: "NetShareEnum"}

// shareInfo1 — SHARE_INFO_1.
type shareInfo1 struct {
	netname *uint16
	typ     uint32
	remark  *uint16
}

// shareInfo2 — SHARE_INFO_2.
type shareInfo2 struct {
	netname     *uint16
	typ         uint32
	remark      *uint16
	permissions uint32
	maxUses     uint32
	currentUses uint32
	path        *uint16
	passwd      *uint16
}

// ShareEnum перечисляет общие папки компьютера host ("" — этого компьютера)
// от имени текущей учётной записи (у службы агента — учётная запись
// компьютера в домене). Только чтение списка, без подключения к папкам.
// Уровень 2 (с локальным путём) требует прав администратора на том
// компьютере; без них — уровень 1 (имя, тип, описание).
func ShareEnum(host string) ([]Share, error) {
	out, err := shareEnum(host, 2)
	if e, ok := err.(*ShareError); ok && e.Code == 5 {
		return shareEnum(host, 1)
	}
	return out, err
}

func shareEnum(host string, level uintptr) ([]Share, error) {
	var srv *uint16
	if host != "" {
		srv = u16(`\\` + host)
	}
	var buf *byte
	var read, total, resume uint32
	r, _, _ := procNetShareEnum.Call(uintptr(unsafe.Pointer(srv)), level, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF,
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if buf != nil {
		defer syscall.NetApiBufferFree(buf)
	}
	if r != 0 && r != 234 { // 234 ERROR_MORE_DATA: с MAX_PREFERRED_LENGTH не бывает
		return nil, &ShareError{Code: uint32(r)}
	}
	out := make([]Share, 0, read)
	if buf == nil || read == 0 {
		return out, nil
	}
	if level == 2 {
		for _, si := range unsafe.Slice((*shareInfo2)(unsafe.Pointer(buf)), read) {
			out = append(out, Share{Name: utf16z(si.netname), Remark: utf16z(si.remark), Path: utf16z(si.path), Type: si.typ})
		}
		return out, nil
	}
	for _, si := range unsafe.Slice((*shareInfo1)(unsafe.Pointer(buf)), read) {
		out = append(out, Share{Name: utf16z(si.netname), Remark: utf16z(si.remark), Type: si.typ})
	}
	return out, nil
}
