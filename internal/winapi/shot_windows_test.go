//go:build windows

package winapi

import (
	"testing"
	"unsafe"
)

// Exercise the GDI selection and GetDIBits ordering without a user desktop or
// capturing actual screen contents. A memory DC and a tiny bitmap are enough.
func TestRestoreBitmapBeforeGetDIBits(t *testing.T) {
	dc, _, _ := procCreateCompatibleDC.Call(0)
	if dc == 0 {
		t.Skip("GDI memory DC is unavailable")
	}
	defer procDeleteDC.Call(dc)
	bmp, _, _ := procCreateCompatibleBM.Call(dc, 2, 2)
	if bmp == 0 {
		t.Skip("GDI bitmap is unavailable")
	}
	defer procDeleteObject.Call(bmp)
	old, _, _ := procSelectObject.Call(dc, bmp)
	if old == 0 || old == ^uintptr(0) {
		t.Fatal("could not select test bitmap")
	}
	if err := restoreSelectedBitmap(dc, old); err != nil {
		t.Fatal(err)
	}
	bi := bitmapInfo{Header: bitmapInfoHeader{
		Size: uint32(unsafe.Sizeof(bitmapInfoHeader{})), Width: 2, Height: -2,
		Planes: 1, BitCount: 32, Compression: biRGB,
	}}
	var pixels [2 * 2 * 4]byte
	r, _, err := procGetDIBits.Call(dc, bmp, 0, 2, uintptr(unsafe.Pointer(&pixels[0])), uintptr(unsafe.Pointer(&bi)), dibRGBColors)
	if r != 2 {
		t.Fatalf("GetDIBits returned %d scan lines: %v", r, err)
	}
}
