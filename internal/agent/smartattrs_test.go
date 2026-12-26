package agent

import (
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestMergeSmartAttrs(t *testing.T) {
	disks := []report.PhysDisk{
		{Name: "WDC WD10EZEX-08WN4A0", Serial: "WD-WCC6Y1234567", Health: "Healthy"},
		{Name: "Samsung SSD 860 EVO 500GB", Serial: "S3Z1NB0K123456X", Health: "Healthy"},
	}
	attrs := []smartAttrs{
		// серийный номер Win32_DiskDrive с пробелами — совпадает после нормализации
		{Inst: `IDE\DiskWDC\1_0`, Serial: "  WD-WCC6Y1234567 ", Model: "WDC WD10EZEX-08WN4A0", A: map[string]int64{"5": 8, "197": 2, "198": 1, "199": 0}},
		// без серийного номера — по модели
		{Inst: `SCSI\Disk&Ven_Samsung\2_0`, Model: "Samsung SSD 860 EVO 500GB", A: map[string]int64{"5": 0, "187": 0, "199": 3}},
		// не найден — отдельная строка
		{Inst: `IDE\DiskST\3_0`, Serial: "ZA1", Model: "ST2000DM008", A: map[string]int64{"5": 40}},
		// атрибутов нет — ничего не добавляется
		{Inst: `IDE\X\4_0`, Model: "X"},
	}
	got := mergeSmartAttrs(disks, attrs)
	if len(got) != 3 {
		t.Fatalf("disks: %+v", got)
	}
	if d := got[0]; !d.Attrs || d.Reallocated != 8 || d.Pending != 2 || d.Uncorrectable != 1 || d.Health != "Healthy" {
		t.Fatalf("wd: %+v", d)
	}
	if d := got[1]; !d.Attrs || d.CRCErrors != 3 || d.Reallocated != 0 {
		t.Fatalf("samsung: %+v", d)
	}
	if d := got[2]; !d.Attrs || d.Name != "ST2000DM008" || d.Serial != "ZA1" || d.Reallocated != 40 {
		t.Fatalf("new: %+v", d)
	}
}
