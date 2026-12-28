package admin

import (
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Плата, BIOS и модули памяти в инвентаризации (1.0.285).
func TestInventoryBoard(t *testing.T) {
	hw := &report.Hardware{Vendor: "Supermicro", Board: &report.HWBoard{Model: "X12DPi-NT6", BIOSVersion: "1.4", BIOSDate: "2023-05-12", StubModel: "Super Server"},
		DIMMs: []report.HWDimm{{SizeMB: 32768, Type: "DDR4"}, {SizeMB: 32768, Type: "DDR4"}, {SizeMB: 16384, Type: "DDR4"}}}
	if m := hw.ModelOrBoard(); m != "плата X12DPi-NT6" {
		t.Fatalf("модель: %q", m)
	}
	det := hwDetails(hw, 0, 0)
	if !strings.Contains(det, "BIOS 1.4 2023-05-12") || !strings.Contains(det, "модули памяти: 1 × 16 ГБ + 2 × 32 ГБ DDR4") || strings.Contains(det, "плата X12") {
		t.Fatalf("детали: %s", det)
	}
	hw.Model = "SYS-1029U-TRT"
	if m := hw.ModelOrBoard(); m != "SYS-1029U-TRT" || !strings.Contains(hwDetails(hw, 0, 0), "плата X12DPi-NT6") {
		t.Fatalf("модель системы есть — плата в деталях: %q / %s", m, hwDetails(hw, 0, 0))
	}
	if (*report.Hardware)(nil).ModelOrBoard() != "" {
		t.Fatal("nil")
	}
}
