//go:build windows

package winapi

// CaptureScreen: снимок всего виртуального экрана (все мониторы) через GDI —
// для «позвать администратора» (agent/assist_windows.go). Вызывать из сеанса
// пользователя: служба в сеансе 0 получила бы пустой экран.
//
// Пиксели читаются напрямую из DIB-секции (CreateDIBSection). Раньше
// использовался GetDIBits: в некоторых RDP-сеансах он возвращал 0, не записав
// GetLastError — «GetDIBits: The operation completed successfully», кадр
// почти не шёл (1.0.89.483). DIB-секция отдаёт буфер сама, вызов не нужен.

import (
	"errors"
	"fmt"
	"image"
	"syscall"
	"unsafe"
)

var (
	procSetProcessDPIAware = &lazyProc{dll: "user32.dll", name: "SetProcessDPIAware"}
	procGetDC              = &lazyProc{dll: "user32.dll", name: "GetDC"}
	procReleaseDC          = &lazyProc{dll: "user32.dll", name: "ReleaseDC"}
	procCreateCompatibleDC = &lazyProc{dll: "gdi32.dll", name: "CreateCompatibleDC"}
	procDeleteDC           = &lazyProc{dll: "gdi32.dll", name: "DeleteDC"}
	procCreateCompatibleBM = &lazyProc{dll: "gdi32.dll", name: "CreateCompatibleBitmap"}
	procCreateDIBSection   = &lazyProc{dll: "gdi32.dll", name: "CreateDIBSection"}
	procSelectObject       = &lazyProc{dll: "gdi32.dll", name: "SelectObject"}
	procDeleteObject       = &lazyProc{dll: "gdi32.dll", name: "DeleteObject"}
	procBitBlt             = &lazyProc{dll: "gdi32.dll", name: "BitBlt"}
)

const (
	srccopy      = 0x00CC0020
	biRGB        = 0
	dibRGBColors = 0
	smXVirtual   = 76
	smYVirtual   = 77
	smCXVirtual  = 78
	smCYVirtual  = 79
)

type bitmapInfoHeader struct {
	Size          uint32
	Width, Height int32
	Planes        uint16
	BitCount      uint16
	Compression   uint32
	SizeImage     uint32
	XPPM, YPPM    int32
	ClrUsed       uint32
	ClrImportant  uint32
}

type bitmapInfo struct {
	Header bitmapInfoHeader
	Color  uint32
}

func metrics(n uintptr) int {
	m, _, _ := procGetSystemMetrics.Call(n)
	return int(m)
}

// gdiError formats a GDI failure. Many GDI calls return FALSE without setting
// GetLastError — the stale errno then reads «The operation completed
// successfully», which is misleading in the panel; a zero errno becomes a
// plain «the call failed».
func gdiError(name string, err error) error {
	var errno syscall.Errno
	if err == nil || (errors.As(err, &errno) && errno == 0) {
		return fmt.Errorf("%s: вызов GDI не прошёл", name)
	}
	return fmt.Errorf("%s: %v", name, err)
}

func restoreSelectedBitmap(dc, old uintptr) error {
	r, _, err := procSelectObject.Call(dc, old)
	if r == 0 || r == ^uintptr(0) {
		return fmt.Errorf("не удалось восстановить исходный растр: %w", gdiError("SelectObject", err))
	}
	return nil
}

// CaptureScreen returns the image of the virtual screen (all monitors). In a
// session without a desktop (e.g. the RDP window is closed) Windows returns
// an empty picture — not an error.
func CaptureScreen() (*image.RGBA, error) {
	procSetProcessDPIAware.Call() // display scaling does not shrink the picture
	w, h := metrics(smCXVirtual), metrics(smCYVirtual)
	if w <= 0 || h <= 0 || w > 20000 || h > 20000 {
		return nil, errors.New("размер экрана не определён")
	}
	hdc, _, callErr := procGetDC.Call(0)
	if hdc == 0 {
		return nil, gdiError("GetDC", callErr)
	}
	defer procReleaseDC.Call(0, hdc)
	return dibCapture(hdc, uintptr(metrics(smXVirtual)), uintptr(metrics(smYVirtual)), uintptr(w), uintptr(h))
}

// dibCapture copies the w×h rectangle at (x, y) of srcDC into a top-down
// 32bpp image. The pixels land in a DIB section we map directly — no
// GetDIBits, which fails in some RDP sessions without setting an error.
func dibCapture(srcDC, x, y, w, h uintptr) (*image.RGBA, error) {
	if w == 0 || h == 0 || w > 20000 || h > 20000 {
		return nil, errors.New("размер экрана не определён")
	}
	mem, _, callErr := procCreateCompatibleDC.Call(srcDC)
	if mem == 0 {
		return nil, gdiError("CreateCompatibleDC", callErr)
	}
	defer procDeleteDC.Call(mem)

	bi := bitmapInfo{Header: bitmapInfoHeader{
		Size:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		Width:       int32(w),
		Height:      -int32(h), // сверху вниз
		Planes:      1,
		BitCount:    32,
		Compression: biRGB,
	}}
	var bits unsafe.Pointer
	bmp, _, callErr := procCreateDIBSection.Call(srcDC, uintptr(unsafe.Pointer(&bi)), dibRGBColors,
		uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 {
		return nil, gdiError("CreateDIBSection", callErr)
	}
	defer procDeleteObject.Call(bmp) // после восстановления выделения (LIFO)
	if bits == nil {
		return nil, errors.New("CreateDIBSection: нет доступа к пикселям")
	}

	old, _, callErr := procSelectObject.Call(mem, bmp)
	if old == 0 || old == ^uintptr(0) {
		return nil, gdiError("SelectObject", callErr)
	}
	// Выделенный растр нельзя удалить — восстановить до DeleteObject (LIFO:
	// этот defer зарегистрирован позже, выполняется раньше).
	defer func() { _ = restoreSelectedBitmap(mem, old) }()

	if r, _, callErr := procBitBlt.Call(mem, 0, 0, w, h, srcDC, x, y, srccopy); r == 0 {
		return nil, gdiError("BitBlt", callErr)
	}

	img := image.NewRGBA(image.Rect(0, 0, int(w), int(h)))
	copy(img.Pix, unsafe.Slice((*byte)(bits), w*h*4))
	// DIB-секция отдаёт BGRA (BI_RGB, 32 бита) — переставляем каналы,
	// альфа-байт в BI_RGB не используется, ставим непрозрачность.
	p := img.Pix
	for i := 0; i < len(p); i += 4 {
		p[i+0], p[i+2] = p[i+2], p[i+0]
		p[i+3] = 255
	}
	return img, nil
}
