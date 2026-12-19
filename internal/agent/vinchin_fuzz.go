package agent

import "testing"

// FuzzVinchinHistory: строки /jobs/history приходят от консоли Vinchin
// (недоверенный ответ чужого устройства в сети клиента) — парсер должен
// держать любые значения полей: пустые, длинные, мусорные типы.
func FuzzVinchinHistory(f *testing.F) {
	f.Add("backup", "DAILY", "Success", "2026-12-18 03:00:00", "2026-12-18 03:40:00")
	f.Add("restore", "", "运行完成", "1766136130", "1766137130")
	f.Add("", "x", "", "", "")
	f.Fuzz(func(t *testing.T, typ, job, status, start, finish string) {
		r, ok := vinchinParseRun(map[string]any{
			"job_type": typ, "job_name": job, "job_status": status,
			"start_time": start, "finish_time": finish,
		})
		if !ok {
			return
		}
		if r.Job == "" || r.Result == "" || r.Finish.IsZero() {
			t.Fatalf("неполный запуск пропущен в источники: %+v", r)
		}
	})
}
