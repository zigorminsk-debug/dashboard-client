package admin

// Самодиагностика панели (1.0.262, приоритет C из плана «Делай всё по
// плану»): одна строка в ежедневной сводке Telegram — место на диске
// данных, ошибки записи data.json и возраст резервной копии данных.
// Панель молча умирает от переполненного диска или побитого data.json —
// теперь это видно самой сводке, без запроса владельца.

import (
	"fmt"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Диски меньше свободного места считаются проблемой.
const selfDiagDiskCrit = 2 << 30 // 2 ГБ

// selfDiagLineLocked — строка сводки: сначала проблемы, потом норма.
// Пустая — только если нечего сказать совсем (место не узнать, копии
// выключены, ошибок нет).
func (a *App) selfDiagLineLocked(now time.Time) string {
	s := a.data.Settings
	free, _, err := winapi.DiskSpace(a.dir)
	if a.dataFreeKnown { // подмена в тестах (selfcheck_test.go)
		free, err = a.dataFreeOverride, nil
	}
	var parts, bad []string
	if err == nil {
		if free < selfDiagDiskCrit {
			bad = append(bad, fmt.Sprintf("мало места на диске данных: %s (нужно хотя бы 2 ГБ)", gb(free)))
		} else {
			parts = append(parts, "на диске данных свободно "+gb(free))
		}
	}
	if a.saveErrs > 0 {
		line := fmt.Sprintf("ошибок записи data.json: %d", a.saveErrs)
		if !a.lastSaveErr.IsZero() {
			line += ", последняя " + humanDuration(now.Sub(a.lastSaveErr)) + " назад"
		}
		bad = append(bad, line)
	}
	if s.DataBackupEnabled && s.DataBackupHours > 0 {
		if a.lastBackupErr != "" {
			bad = append(bad, "ошибка создания копии данных: "+a.lastBackupErr)
		}
		if a.lastBackup.IsZero() {
			bad = append(bad, "резервной копии данных ещё не было")
		} else if age := now.Sub(a.lastBackup); age > 2*time.Duration(s.DataBackupHours)*time.Hour {
			bad = append(bad, fmt.Sprintf("копия данных %s назад (должна быть каждые %d ч)", humanDuration(age), s.DataBackupHours))
		} else {
			parts = append(parts, "копия данных "+humanDuration(age)+" назад")
		}
	}
	if len(bad) > 0 {
		return "⚠ " + strings.Join(bad, "; ") + (func() string {
			if len(parts) > 0 {
				return " · " + strings.Join(parts, "; ")
			}
			return ""
		})()
	}
	return strings.Join(parts, "; ")
}
