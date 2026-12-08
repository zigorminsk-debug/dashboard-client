//go:build windows

package winapi

// CaptureScreen: снимок всего виртуального экрана (все мониторы) через GDI —
// для «позвать администратора» (agent/assist_windows.go). Вызывать из сеанса
// пользователя: служба в сеансе 0 получила бы пустой экран.

import (
	"errors"
	"fmt"
	"image"
	"syscall"
	"unsafe"
)

var (
	gdi32                  = syscall.NewLazyDLL("gdi32.dll")
	procSetProcessDPIAware = user32.NewProc("SetProcessDPIAware")
	procGetDC              = user32.NewProc("GetDC")
	procReleaseDC          = user32.NewProc("ReleaseDC")
	procCreateCompatibleDC = gdi32.NewProc("CreateCompatibleDC")
	procDeleteDC           = gdi32.NewProc("DeleteDC")
	procCreateCompatibleBM = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject       = gdi32.NewProc("SelectObject")
	procDeleteObject       = gdi32.NewProc("DeleteObject")
	procBitBlt             = gdi32.NewProc("BitBlt")
	procGetDIBits          = gdi32.NewProc("GetDIBits")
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

func restoreSelectedBitmap(dc, old uintptr) error {
	r, _, err := procSelectObject.Call(dc, old)
	if r == 0 || r == ^uintptr(0) {
		return fmt.Errorf("SelectObject: не удалось восстановить исходный растр: %v", err)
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
	hdc, _, _ := procGetDC.Call(0)
	if hdc == 0 {
		return nil, errors.New("GetDC: нет контекста устройства")
	}
	defer procReleaseDC.Call(0, hdc)
	mem, _, _ := procCreateCompatibleDC.Call(hdc)
	if mem == 0 {
		return nil, errors.New("CreateCompatibleDC: нет контекста памяти")
	}
	defer procDeleteDC.Call(mem)
	bmp, _, _ := procCreateCompatibleBM.Call(hdc, uintptr(w), uintptr(h))
	if bmp == 0 {
		return nil, errors.New("CreateCompatibleBitmap: нет растра")
	}
	defer procDeleteObject.Call(bmp)
	old, _, _ := procSelectObject.Call(mem, bmp)
	if old == 0 || old == ^uintptr(0) {
		return nil, errors.New("SelectObject: растр не выбран")
	}
	selected := true
	defer func() {
		if selected {
			procSelectObject.Call(mem, old)
		}
	}()
	if r, _, callErr := procBitBlt.Call(mem, 0, 0, uintptr(w), uintptr(h), hdc,
		uintptr(metrics(smXVirtual)), uintptr(metrics(smYVirtual)), srccopy); r == 0 {
		return nil, fmt.Errorf("BitBlt: %v", callErr)
	}
	// GetDIBits requires that bmp is not selected into a device context.
	// Restore the original bitmap before reading or deleting this one.
	if err := restoreSelectedBitmap(mem, old); err != nil {
		return nil, err
	}
	selected = false
	bi := bitmapInfo{Header: bitmapInfoHeader{
		Size:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		Width:       int32(w),
		Height:      -int32(h), // сверху вниз
		Planes:      1,
		BitCount:    32,
		Compression: biRGB,
	}}
	buf := make([]byte, w*h*4)
	r, _, callErr := procGetDIBits.Call(hdc, bmp, 0, uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bi)), dibRGBColors)
	if r == 0 {
		return nil, fmt.Errorf("GetDIBits: %v", callErr)
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	// GetDIBits отдаёт BGRA (BI_RGB, 32 бита) — переставляем каналы
	for i, j := 0, 0; i < len(buf); i, j = i+4, j+4 {
		img.Pix[j+0] = buf[i+2]
		img.Pix[j+1] = buf[i+1]
		img.Pix[j+2] = buf[i+0]
		img.Pix[j+3] = 255
	}
	return img, nil
}
