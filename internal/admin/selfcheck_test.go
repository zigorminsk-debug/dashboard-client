package admin

// Самодиагностика панели (selfcheck.go, 1.0.262): строка ежедневной сводки —
// место на диске данных, ошибки data.json, возраст копии данных.

import (
	"strings"
	"testing"
	"time"
)

func TestSelfDiagLine(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()

	// всё хорошо: копия 3 ч назад при сроке 26 ч
	a.mu.Lock()
	a.lastBackup = now.Add(-3 * time.Hour)
	line := a.selfDiagLineLocked(now)
	a.mu.Unlock()
	if !strings.Contains(line, "копия данных 3 ч") || strings.Contains(line, "⚠") {
		t.Fatalf("норма: %q", line)
	}

	// мало места на диске
	a.mu.Lock()
	a.dataFreeOverride, a.dataFreeKnown = uint64(1288490189), true // 1.2 ГБ
	line = a.selfDiagLineLocked(now)
	a.mu.Unlock()
	if !strings.Contains(line, "мало места") || !strings.Contains(line, "⚠") {
		t.Fatalf("диск: %q", line)
	}

	// ошибки записи data.json
	a.mu.Lock()
	a.saveErrs, a.lastSaveErr = 3, now.Add(-20*time.Minute)
	line = a.selfDiagLineLocked(now)
	a.mu.Unlock()
	if !strings.Contains(line, "ошибок записи data.json: 3") {
		t.Fatalf("data.json: %q", line)
	}

	// копия просрочена (60 ч при сроке 26 ч) и ошибка копии
	a.mu.Lock()
	a.data.Settings.DataBackupHours = 26
	a.lastBackup, a.lastBackupErr = now.Add(-60*time.Hour), "диск переполнен"
	line = a.selfDiagLineLocked(now)
	a.mu.Unlock()
	for _, want := range []string{"2 д 12 ч назад", "26 ч", "ошибка создания копии"} {
		if !strings.Contains(line, want) {
			t.Fatalf("нет %q: %q", want, line)
		}
	}

	// копии выключены — про копию не пишет
	a.mu.Lock()
	a.data.Settings.DataBackupEnabled = false
	a.lastBackupErr = ""
	line = a.selfDiagLineLocked(now)
	a.mu.Unlock()
	if strings.Contains(line, "копия") {
		t.Fatalf("копии выключены, но строка есть: %q", line)
	}
}
