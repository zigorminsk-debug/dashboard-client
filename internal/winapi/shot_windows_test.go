//go:build windows

package winapi

import (
	"syscall"
	"testing"
)

// The capture pipeline must work without a user desktop: a memory DC with a
// small bitmap is the source, CreateDIBSection is the destination. GetDIBits
// is no longer used in production — it failed in some RDP sessions while
// returning 0 with GetLastError=0 («GetDIBits: The operation completed
// successfully», 1.0.89.483).
func TestDIBSectionCapture(t *testing.T) {
	src, _, _ := procCreateCompatibleDC.Call(0)
	if src == 0 {
		t.Skip("GDI memory DC is unavailable")
	}
	defer procDeleteDC.Call(src)
	srcBmp, _, _ := procCreateCompatibleBM.Call(src, 8, 6)
	if srcBmp == 0 {
		t.Skip("GDI bitmap is unavailable")
	}
	old, _, _ := procSelectObject.Call(src, srcBmp)
	if old == 0 || old == ^uintptr(0) {
		procDeleteObject.Call(srcBmp)
		t.Skip("could not select source bitmap")
	}

	img, err := dibCapture(src, 0, 0, 8, 6)

	// deselect and delete explicitly: DeleteObject fails on a selected bitmap
	procSelectObject.Call(src, old)
	procDeleteObject.Call(srcBmp)

	if err != nil {
		t.Fatal(err)
	}
	if img == nil {
		t.Fatal("пустой снимок")
	}
	if b := img.Bounds(); b.Dx() != 8 || b.Dy() != 6 {
		t.Fatalf("размер снимка %v, ждём 8x6", b)
	}
	// BGRA → RGBA with an opaque alpha byte
	for i := 0; i < len(img.Pix); i += 4 {
		if img.Pix[i+3] != 255 {
			t.Fatalf("пиксель %d не непрозрачный: %v", i, img.Pix[i:i+4])
		}
	}
}

// gdiError must not surface the stale GetLastError=0 as «success» — the panel
// would show «The operation completed successfully» as the reason.
func TestGDIErrorZeroErrno(t *testing.T) {
	err := gdiError("GetDIBits", syscall.Errno(0))
	if err == nil || err.Error() != "GetDIBits: вызов GDI не прошёл" {
		t.Fatalf("gdiError(0): %v", err)
	}
	err = gdiError("BitBlt", syscall.Errno(5))
	if err == nil || err.Error() == "BitBlt: вызов GDI не прошёл" {
		t.Fatalf("gdiError(5) потерял причину: %v", err)
	}
	if err = gdiError("GetDC", nil); err == nil || err.Error() != "GetDC: вызов GDI не прошёл" {
		t.Fatalf("gdiError(nil): %v", err)
	}
}
