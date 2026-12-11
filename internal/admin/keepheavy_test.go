package admin

import (
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Частичный отчёт (первый отчёт нового агента, check установщика) восстанавливает
// тяжёлые поля прошлого отчёта — ID удалённого доступа не должны теряться:
// без них в «Система» пропадала бы строка RustDesk ID, принесённая полным отчётом.
func TestKeepHeavyKeepsRemoteIDs(t *testing.T) {
	old := &report.Report{
		RustDeskID: "432430822", AnyDeskID: "12345678",
		OS: "Microsoft Windows Server 2025", Partial: false,
	}
	r := &report.Report{Partial: true, OS: "windows"}
	keepHeavy(r, old)
	if r.RustDeskID != "432430822" {
		t.Errorf("keepHeavy() потерял RustDeskID: %q", r.RustDeskID)
	}
	if r.AnyDeskID != "12345678" {
		t.Errorf("keepHeavy() потерял AnyDeskID: %q", r.AnyDeskID)
	}
	if r.OS != "Microsoft Windows Server 2025" {
		t.Errorf("keepHeavy() потерял OS: %q", r.OS)
	}
	if r.Partial {
		t.Error("keepHeavy() должен перенести old.Partial (false)")
	}
}
