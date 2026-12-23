package agent

// Протокол консоли Vinchin (vinchin.go, 1.0.192): подпись, статусы,
// разбор истории заданий в report.Backup.

import (
	"bytes"
	"net"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func TestVinchinSign(t *testing.T) {
	if err := vinchinSelfTest(); err != nil {
		t.Fatalf("selftest: %v", err)
	}
	// подпись должна зависеть от содержимого (другой timestamp → другой sign)
	p1 := vinchinSign(map[string]any{"a": "1", "timestamp": 1700000000000})
	p2 := vinchinSign(map[string]any{"a": "1", "timestamp": 1700000000001})
	if p1["sign"] == p2["sign"] {
		t.Fatalf("подпись не зависит от timestamp")
	}
}

func TestVinchinRSA(t *testing.T) {
	enc := vinchinRSAEncrypt("secret")
	if enc == "" {
		t.Fatal("RSA-шифрование не удалось")
	}
	if strings.Contains(enc, "secret") {
		t.Fatal("открытый текст в шифртексте")
	}
}

func TestVinchinStatus(t *testing.T) {
	cases := map[string]string{
		"Success":                    "Success",
		"Job finished successfully": "Success",
		"运行完成":                       "Success",
		"Failed":                     "Failed",
		"Backup error":               "Failed",
		"失败":                         "Failed",
		"Stopped":                    "Warning",
		"Cancelled by admin":         "Warning",
		"внезапный статус":           "Failed", // неизвестное — не успех
	}
	for in, want := range cases {
		if got := vinchinStatus(in); got != want {
			t.Errorf("vinchinStatus(%q) = %q, надо %q", in, got, want)
		}
	}
}

func TestVinchinParseRun(t *testing.T) {
	// restore/migrate/verify пропускаются
	for _, typ := range []string{"restore", "recover", "verify", "migration", "mount", "instant"} {
		if _, ok := vinchinParseRun(map[string]any{"job_name": "x", "job_type": typ, "job_status": "Success", "finish_time": "2026-12-18 10:00:00"}); ok {
			t.Errorf("тип %q не должен попадать в источники", typ)
		}
	}
	r, ok := vinchinParseRun(map[string]any{
		"job_name": "DAILY VM", "job_type": "backup", "job_status": "Failed",
		"start_time": "2026-12-18 03:00:00", "finish_time": "2026-12-18 03:22:10"})
	if !ok {
		t.Fatal("backup-задание не разобрано")
	}
	if r.Result != "Failed" || r.Job != "DAILY VM" || r.Status != "Failed" {
		t.Fatalf("%+v", r)
	}
	if r.Finish.IsZero() {
		t.Fatal("finish не распознан")
	}
}

func TestVinchinJobRows(t *testing.T) {
	rows := []map[string]any{
		{"job_name": "WEEKLY", "job_type": "backup", "job_status": "Success", "finish_time": "2026-12-15 04:00:00"},
		{"job_name": "DAILY", "job_type": "backup", "job_status": "Success", "finish_time": "2026-12-18 03:00:00"},
		{"job_name": "DAILY", "job_type": "backup", "job_status": "Failed", "finish_time": "2026-12-18 03:40:00"},
		{"job_name": "COPY-restore", "job_type": "restore", "job_status": "Success", "finish_time": "2026-12-18 05:00:00"},
	}
	out := vinchinJobRows(rows, "Vinchin", "https://localhost", 26)
	if len(out) != 2 {
		t.Fatalf("источников %d, надо 2 (restore пропущен): %+v", len(out), out)
	}
	var daily, weekly *report.Backup
	for i := range out {
		switch {
		case strings.Contains(out[i].Name, "DAILY"):
			daily = &out[i]
		case strings.Contains(out[i].Name, "WEEKLY"):
			weekly = &out[i]
		}
	}
	if daily == nil || weekly == nil {
		t.Fatalf("%+v", out)
	}
	// DAILY: последний запуск — Failed, последняя успешная — 03:00
	if daily.Result != "Failed" || daily.Last.IsZero() || daily.LastRun.IsZero() {
		t.Fatalf("daily: %+v", daily)
	}
	if daily.LastRun.Before(daily.Last) {
		t.Fatalf("последний запуск раньше последней успешной: %+v", daily)
	}
	if weekly.Result != "Success" || weekly.Last.IsZero() || !weekly.LastRun.Equal(weekly.Last) {
		t.Fatalf("weekly: %+v", weekly)
	}
	if weekly.MaxAgeH != 26 || weekly.Kind != "vinchin" || weekly.Path != "localhost" {
		t.Fatalf("weekly поля: %+v", weekly)
	}
}

func TestVinchinTaskRowsError(t *testing.T) {
	// недоступная консоль → один источник с Error (вердикт «не проверить»)
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: "https://127.0.0.1:59999", User: "admin", Pass: "x", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || rows[0].Error == "" {
		t.Fatalf("нет источника с ошибкой: %+v", rows)
	}
	if !strings.Contains(rows[0].Name, "Vinchin") || rows[0].Kind != "vinchin" {
		t.Fatalf("%+v", rows[0])
	}
}

func TestVinchinBackupsNoTasks(t *testing.T) {
	// нет задач vinchin → пусто и без ошибок (задачи из других тестов не мешают:
	// currentTasks читает tasks.json папки агента — в тестах её нет)
	rows := vinchinBackups()
	if len(rows) != 0 {
		t.Fatalf("без задач должно быть пусто: %+v", rows)
	}
}

func TestVinchinAESRoundTrip(t *testing.T) {
	plain := []byte(`{"offset":0,"limit":100,"timestamp":1700000000000}`)
	enc, err := vinchinAES(plain)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(enc) == hex.EncodeToString(plain) {
		t.Fatal("шифртекст равен открытому тексту")
	}
	open, err := vinchinAESOpen(enc)
	if err != nil {
		t.Fatal(err)
	}
	if string(open) != string(plain) {
		t.Fatalf("round-trip: %q", open)
	}
}

// время из консоли: строка «2026-12-18 03:22:10» и unix-секунды
func TestVinchinTime(t *testing.T) {
	tm := vinchinTime("2026-12-18 03:22:10")
	if tm.IsZero() || tm.Year() != 2026 {
		t.Fatalf("%v", tm)
	}
	tm = vinchinTime(float64(1766136130))
	if tm.Year() != 2025 && tm.Year() != 2026 {
		t.Fatalf("unix: %v", tm)
	}
	if !vinchinTime("").IsZero() {
		t.Fatal("пустая строка не ноль")
	}
	if time.Time.IsZero(vinchinTime("мусор")) {
		t.Log("мусор → ноль (ok)")
	}
}

func TestVinchinBatchVariants(t *testing.T) {
	row := map[string]any{"jobName": "DAILY"}
	cases := []any{
		map[string]any{"rows": []any{row}, "total": float64(1)},
		map[string]any{"records": []any{row}},
		map[string]any{"data": map[string]any{"result": map[string]any{"items": []any{row}}}},
		[]any{row},
	}
	for i, data := range cases {
		rows, total := vinchinBatch(data)
		if len(rows) != 1 || total < 1 {
			t.Fatalf("case %d: rows=%v total=%d", i, rows, total)
		}
	}
}

// TestVinchinBatchEmbeddedJSON — Vinchin 8.3 может вернуть форму
// {title:string, values:string}, где values содержит JSON-массив строк
// истории, иногда ещё раз обёрнутый JSON-строкой.
func TestVinchinBatchEmbeddedJSON(t *testing.T) {
	row := map[string]any{
		"jobName": "DAILY", "jobStatus": "Success",
		"endTime": "2026-12-20 03:00:00",
	}
	encoded, err := json.Marshal([]any{row})
	if err != nil {
		t.Fatal(err)
	}
	doubleEncoded, err := json.Marshal(string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	rowJSON, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	arrayOfStrings, err := json.Marshal([]string{string(rowJSON)})
	if err != nil {
		t.Fatal(err)
	}
	withBOMAndPrefix := "\ufeff)]}',\n" + string(encoded)
	htmlEscaped := strings.ReplaceAll(string(encoded), `"`, "&quot;")
	cases := []any{
		map[string]any{"title": "history", "values": string(encoded)},
		map[string]any{"title": "history", "values": string(doubleEncoded)},
		map[string]any{"title": "history", "values": string(arrayOfStrings)},
		map[string]any{"title": "history", "values": withBOMAndPrefix},
		map[string]any{"title": "history", "values": htmlEscaped},
	}
	for i, data := range cases {
		rows, total := vinchinBatch(data)
		if len(rows) != 1 || total != 1 {
			t.Fatalf("case %d: rows=%v total=%d", i, rows, total)
		}
		if got, ok := rows[0].(map[string]any); !ok || got["jobName"] != "DAILY" {
			t.Fatalf("case %d: embedded row=%v", i, rows[0])
		}
	}
}

func TestVinchinBatchColumnarAndNamedRows(t *testing.T) {
	columnar := map[string]any{
		"jobName":   []any{"DAILY"},
		"jobStatus": []any{"Success"},
		"endTime":   []any{"2026-12-20 03:00:00"},
	}
	named := map[string]any{
		"DAILY": map[string]any{
			"status": "Success", "endTime": "2026-12-20 03:00:00",
		},
	}
	for name, data := range map[string]any{"columnar": columnar, "named": named} {
		rows, total := vinchinBatch(data)
		if len(rows) != 1 || total != 1 {
			t.Fatalf("%s: rows=%v total=%d", name, rows, total)
		}
		row, ok := rows[0].(map[string]any)
		if !ok || strings.TrimSpace(vinchinField(row, "jobName", "job_name")) != "DAILY" {
			t.Fatalf("%s: имя задания не восстановлено: %v", name, rows[0])
		}
	}
}

// TestVinchinNotJSONDiagnostic — «ответ не JSON» теперь содержит статус и
// первые байты ответа: видно, ЧТО отвечает по адресу (веб-страница консоли,
// заглушка nginx, пустой ответ) — 1.0.203, по образцу клиента GLPI backupinfo.
func TestVinchinNotJSONDiagnostic(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!DOCTYPE html>\n<html lang=\"en\"><head><title>Vinchin</title></head><body>login page</body></html>")
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "x", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || rows[0].Error == "" {
		t.Fatalf("нет источника с ошибкой: %+v", rows)
	}
	e := rows[0].Error
	if !strings.Contains(e, "ответ не JSON") || !strings.Contains(e, "HTTP 200") || !strings.Contains(e, "<!DOCTYPE html>") {
		t.Fatalf("в ошибке нет диагностики: %s", e)
	}
}

// TestVinchinLoginTriesPlaintext — если консоль отклонила RSA-форму (обе
// строки шифрованы), клиент пробует запасные комбинации и входит открытой
// формой; у успешной попытки username шифрованный, в теле есть very_code,
// remember и loginFlag — как у рабочего запроса веб-интерфейса.
func TestVinchinLoginTriesPlaintext(t *testing.T) {
	logins := 0
	var lastUser string
	var lastBody map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			logins++
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			lastUser, _ = body["username"].(string)
			lastBody = body
			if body["password"] == "plainpass" {
				fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok123"}}`)
				return
			}
			fmt.Fprint(w, `{"success":false,"code":-1,"message":2,"data":{"failCount":`+fmt.Sprint(logins)+`,"lockCount":0,"maxCount":0,"time":0}}`)
		case "/api/v1/jobs/history":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[{"job_name":"DAILY","job_type":"backup","job_status":"Success","finish_time":"2026-12-18 03:00:00"}]}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	c := newVinchinClient(srv.URL, "admin", "plainpass", "")
	rows, err := c.history(10)
	if err != nil {
		t.Fatalf("история не получена: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("строк %d, надо 1: %+v", len(rows), rows)
	}
	// 1) RSA+RSA — отказ; 2) открытый user + RSA-пароль — отказ; 3) успех
	if logins != 3 {
		t.Fatalf("попыток входа %d, надо 3", logins)
	}
	if lastUser == "admin" {
		t.Fatal("успешная попытка с открытым username — RSA-форма не проверена")
	}
	for _, k := range []string{"very_code", "remember", "loginFlag"} {
		if _, ok := lastBody[k]; !ok {
			t.Fatalf("в теле login нет %s: %v", k, lastBody)
		}
	}
}

// TestVinchinNumericMessage — конверт консоли с числовым message (id текста)
// и счётчиком failCount: раньше числовое message ломало разбор и отказ входа
// маскировался под «ответ не JSON»; теперь видны код, message и попытки.
func TestVinchinNumericMessage(t *testing.T) {
	logins := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/login" {
			logins++
			fmt.Fprint(w, `{"success":false,"code":-1,"message":2,"data":{"failCount":`+fmt.Sprint(logins)+`,"lockCount":0,"maxCount":0,"time":0,"user":""}}`)
			return
		}
		fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "bad", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || rows[0].Error == "" {
		t.Fatalf("нет источника с ошибкой: %+v", rows)
	}
	e := rows[0].Error
	if strings.Contains(e, "ответ не JSON") {
		t.Fatalf("числовой message не должен маскироваться под «не JSON»: %s", e)
	}
	if !strings.Contains(e, "код -1") || !strings.Contains(e, "неудачных попыток входа: 4") {
		t.Fatalf("в ошибке нет кода и счётчика попыток (4 попытки входа): %s", e)
	}
	// фрагмент data и итог двух попыток (RSA + открытый пароль)
	if !strings.Contains(e, `"user":""`) || !strings.Contains(e, "вход не выполнен") {
		t.Fatalf("в ошибке нет data и итога попыток: %s", e)
	}
}

// TestVinchinHistoryFallback — у консоли нет маршрута /jobs/history
// (WEB_ROUTE_ERROR): история берётся GET /users/history, как у веб-интерфейса
// этой консоли (дамп браузера, декабрь 2026); поля могут быть camelCase.
func TestVinchinHistoryFallback(t *testing.T) {
	jobs, users, usersGet := 0, 0, 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			jobs++
			fmt.Fprint(w, `{"success":false,"code":-1,"message":"WEB_ROUTE_ERROR/api/v1/jobs/history","data":null}`)
		case "/api/v1/users/history":
			users++
			if r.Method == http.MethodGet {
				usersGet++
			}
			// история несвежая (48 ч) — 1.0.233 перебирает ВСЕ стили, а не
			// останавливается на первом рабочем: POST /users/history тоже
			// вызывается (и тоже должен быть безопасен)
			stale := time.Now().Add(-48 * time.Hour).Format("2006-01-02 15:04:05")
			staleFail := time.Now().Add(-47*time.Hour - 30*time.Minute).Format("2006-01-02 15:04:05")
			fmt.Fprintf(w, `{"success":true,"code":0,"message":"","data":{"total":2,"rows":[`+
				`{"jobName":"DAILY","jobType":"backup","jobStatus":"Success","finishTime":"%s"},`+
				`{"jobName":"DAILY","jobType":"backup","jobStatus":"Failed","finishTime":"%s"}]}}`, stale, staleFail)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if jobs < 1 || users < 2 || usersGet != 1 {
		t.Fatalf("вызовы: jobs=%d users=%d (GET %d), надо jobs≥1, users=2 (GET+POST), GET=1", jobs, users, usersGet)
	}
	if len(rows) != 1 {
		t.Fatalf("источников %d, надо 1 (DAILY): %+v", len(rows), rows)
	}
	// последний запуск Failed (04:30), последняя успешная — 03:00
	if rows[0].Result != "Failed" || rows[0].Last.IsZero() || rows[0].LastRun.IsZero() {
		t.Fatalf("DAILY разобран неверно: %+v", rows[0])
	}
	if rows[0].Last.After(rows[0].LastRun) {
		t.Fatalf("успех позже последнего запуска: %+v", rows[0])
	}
}

// TestVinchinHistoryUnrecognized — история получена, но поля не совпали ни с
// одним известным именем: источник с ошибкой-образцом первой строки, чтобы
// по тревоге было видно, как консоль называет поля.
func TestVinchinHistoryUnrecognized(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			fmt.Fprint(w, `{"success":false,"code":-1,"message":"WEB_ROUTE_ERROR/api/v1/jobs/history","data":null}`)
		case "/api/v1/users/history":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":[{"foo":"bar","n":1}]}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || rows[0].Error == "" {
		t.Fatalf("нет источника с ошибкой: %+v", rows)
	}
	if !strings.Contains(rows[0].Error, "формат истории не распознан") || !strings.Contains(rows[0].Error, "foo") {
		t.Fatalf("в ошибке нет образца строки: %s", rows[0].Error)
	}
}

// TestVinchinHistoryPaginationVariant — Vinchin 8.3 may accept the route but
// return an empty page for the older offset/limit names. The client must try
// the page/pageSize contract before declaring that history is empty.
func TestVinchinHistoryPaginationVariant(t *testing.T) {
	basic, page := 0, 0
	// 1.0.251: горизонт «мусора истории» 3× «Не старше, ч» — дата запуска
	// должна быть свежей относительно момента теста, иначе строка честно
	// уйдёт в скрытые (горизонт при 26 ч — 78 ч)
	recent := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04:05")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if _, ok := body["offset"]; ok {
				basic++
				fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":0,"rows":[]}}`)
				return
			}
			if pv, ok := body["page"].(float64); ok {
				page++
				if int(pv) > 1 { // страница 2 — история кончилась
					fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"pagination":{"total":1},"items":[]}}`)
					return
				}
				fmt.Fprintf(w, `{"success":true,"code":0,"message":"","data":{"pagination":{"total":1},"items":[{"jobName":"DAILY","jobStatus":"Success","endTime":"%s"}]}}`, recent)
				return
			}
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"rows":[]}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if basic != 1 || page < 1 {
		t.Fatalf("варианты пагинации: basic=%d page=%d (page ≥ 1 — страница 1 и проверка конца)", basic, page)
	}
	if len(rows) != 1 || rows[0].Error != "" || !strings.Contains(rows[0].Name, "DAILY") {
		t.Fatalf("история не разобрана после смены пагинации: %+v", rows)
	}
}

// TestVinchinEmptyHistoryDiagnostic — empty 200 responses stay visible with
// route and shape, rather than looking like a missing source.
func TestVinchinEmptyHistoryDiagnostic(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"pagination":{"total":0},"items":[]}}`)
		case "/api/v1/users/history":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"records":[]}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || rows[0].Error == "" {
		t.Fatalf("пустая история не показана: %+v", rows)
	}
	if !strings.Contains(rows[0].Error, "форма ответа") || !strings.Contains(rows[0].Error, "items") {
		t.Fatalf("в диагностике нет формы ответа: %s", rows[0].Error)
	}
	if !strings.Contains(rows[0].Error, "0 распознанных записей") {
		t.Fatalf("диагностика не отделяет пустую историю от формата: %s", rows[0].Error)
	}
	if !strings.Contains(rows[0].Error, "email/SMTP") || !strings.Contains(rows[0].Error, "не проверяется") {
		t.Fatalf("диагностика смешивает историю с email: %s", rows[0].Error)
	}
}

// TestVinchinHistoryEmbeddedValues — полный ответ маршрута /users/history
// с формой {title:string, values:string}: строка values должна превратиться
// в обычные строки истории, а не в диагностическую пустую историю.
func TestVinchinHistoryEmbeddedValues(t *testing.T) {
	recent := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04:05") // горизонт 3× (1.0.251)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			fmt.Fprint(w, `{"success":false,"code":-1,"message":"WEB_ROUTE_ERROR/api/v1/jobs/history","data":null}`)
		case "/api/v1/users/history":
			fmt.Fprintf(w, `{"success":true,"code":0,"message":"","data":{"title":"history","values":"[{\"jobName\":\"DAILY\",\"jobType\":\"backup\",\"jobStatus\":\"Success\",\"endTime\":\"%s\"}]"}}`, recent)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || rows[0].Error != "" {
		t.Fatalf("values-string история не разобрана: %+v", rows)
	}
	if !strings.Contains(rows[0].Name, "DAILY") || rows[0].Result != "Success" || rows[0].Last.IsZero() {
		t.Fatalf("строка истории разобрана неверно: %+v", rows[0])
	}
}

// TestVinchinLoginPHPWarm — по клиенту zabbix-шаблона Vinchin 9: входу
// предшествует GET /login.php (анонимная сессия, cookie BackupSystem), а
// конверт успеха принимается и без success:true — {message:1,data:{result:1,
// access_token}}.
func TestVinchinLoginPHPWarm(t *testing.T) {
	recent := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04:05") // горизонт 3× (1.0.251)
	loginPHP, logins := 0, 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/login.php":
			loginPHP++
			w.Header().Set("Set-Cookie", "BackupSystem=anon123; Path=/; HttpOnly")
			fmt.Fprint(w, "<html>ok</html>")
		case "/api/v1/login":
			logins++
			ck, _ := r.Cookie("BackupSystem")
			if ck == nil || ck.Value != "anon123" {
				t.Errorf("login без cookie сессии из /login.php")
			}
			fmt.Fprint(w, `{"message":1,"data":{"result":1,"access_token":"tok9"}}`)
		case "/api/v1/jobs/history":
			fmt.Fprintf(w, `{"success":true,"code":0,"message":"","data":{"rows":[{"jobName":"DAILY","jobType":"backup","jobStatus":"Success","finishTime":"%s"}]}}`, recent)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if loginPHP == 0 {
		t.Fatal("GET /login.php не выполнен перед входом")
	}
	if logins != 1 {
		t.Fatalf("попыток входа %d, надо 1 (конверт Vinchin 9 принят)", logins)
	}
	if len(rows) != 1 {
		t.Fatalf("источников %d, надо 1: %+v", len(rows), rows)
	}
}

// TestVinchinHistoryGetParams — POST /jobs/history отсутствует
// (WEB_ROUTE_ERROR), но GET с offset/limit в query работает (как у
// zabbix-клиента Vinchin 9): должен использоваться именно он. История
// свежая — другие стили (users/history) не пробуются вовсе (1.0.233).
func TestVinchinHistoryGetParams(t *testing.T) {
	getOK := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			if r.Method == http.MethodGet && strings.Contains(r.URL.RawQuery, "limit=") && strings.Contains(r.URL.RawQuery, "offset=") {
				if r.URL.Query().Get("offset") != "0" { // страница 2 — история кончилась
					fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[]}}`)
					return
				}
				getOK = true
				fresh := time.Now().Add(-time.Hour).Format("2006-01-02 15:04:05")
				fmt.Fprintf(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[{"job_name":"DAILY","job_type":"backup","job_status":"Success","finish_time":"%s"}]}}`, fresh)
				return
			}
			fmt.Fprint(w, `{"success":false,"code":-1,"message":"WEB_ROUTE_ERROR/api/v1/jobs/history","data":null}`)
		case "/api/v1/users/history":
			t.Error("users/history не должен вызываться, когда GET /jobs/history работает")
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if !getOK {
		t.Fatal("GET /jobs/history с offset/limit не выполнен")
	}
	if len(rows) != 1 || rows[0].Error != "" || !strings.Contains(rows[0].Name, "DAILY") {
		t.Fatalf("история через GET не разобрана: %+v", rows)
	}
}

// TestVinchinJobListNotHistory — консоль отвечает на POST /jobs/history
// списком ЗАДАНИЙ (create_time, статус последнего запуска), а запуски
// отдаёт только GET /jobs/history?offset=0&limit=N (рабочий клиент
// zabbix-шаблона Vinchin 9). Список заданий не должен приниматься за
// историю: «последняя копия» оказалась бы датой создания задания.
func TestVinchinJobListNotHistory(t *testing.T) {
	getRuns := false
	recentS := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04:05") // горизонт 3× (1.0.251): свежие даты относительно момента теста
	recentF := time.Now().Add(-110 * time.Minute).Format("2006-01-02 15:04:05")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			if r.Method == http.MethodGet && r.URL.Query().Has("offset") {
				if r.URL.Query().Get("offset") != "0" { // страница 2 — история кончилась
					fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[]}}`)
					return
				}
				getRuns = true
				fmt.Fprintf(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[`+
					`{"job_name":"VM Daily","job_type":"backup","job_status":"Success","start_time":"%s","finish_time":"%s"}]}}`, recentS, recentF)
				return
			}
			// POST и GET без параметров: список заданий — только create_time
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[`+
				`{"job_name":"VM Daily","job_type":"backup","job_status":"Success","create_time":"2026-05-18 05:26:33"}]}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if !getRuns {
		t.Fatal("GET /jobs/history?offset= не выполнен — POST со списком заданий был принят")
	}
	if len(rows) != 1 || rows[0].Error != "" || !strings.Contains(rows[0].Name, "VM Daily") {
		t.Fatalf("запуск не разобран: %+v", rows)
	}
	if want := recentF; rows[0].Last.Format("2006-01-02 15:04:05") != want {
		t.Fatalf("последняя копия %s, надо %s — из create_time задания, а не из истории запусков", rows[0].Last, want)
	}
	if rows[0].LastRun.Before(rows[0].Last) {
		t.Fatalf("последний запуск раньше последней успешной: %+v", rows[0])
	}
}

// TestVinchinCreatedOnlyDiagnostic — все маршруты отвечают списком заданий
// (create_time, времени запуска нет нигде): источник с ошибкой-образцом,
// а не ложная «последняя копия» с датой создания задания.
func TestVinchinCreatedOnlyDiagnostic(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[`+
				`{"job_name":"VM Daily","job_type":"backup","job_status":"Success","create_time":"2026-05-18 05:26:33"}]}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || rows[0].Error == "" {
		t.Fatalf("нет диагностики: %+v", rows)
	}
	if !strings.Contains(rows[0].Error, "формат истории не распознан") || !strings.Contains(rows[0].Error, "create_time") {
		t.Fatalf("в ошибке нет образца с create_time: %s", rows[0].Error)
	}
	if !strings.Contains(rows[0].Error, "строки без времени запуска") {
		t.Fatalf("нет указания на отсутствие времени запуска: %s", rows[0].Error)
	}
}

// TestVinchinHistoryPagedOldestFirst — консоль сортирует историю «от старых
// к новым» и честно листается offset/limit: агент должен дочитать страницы до
// свежих запусков, а не остановиться на первых днях жизни задания.
func TestVinchinHistoryPagedOldestFirst(t *testing.T) {
	recentS := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04:05") // горизонт 3× (1.0.251): свежие даты относительно момента теста
	recentF := time.Now().Add(-110 * time.Minute).Format("2006-01-02 15:04:05")
	pages := []string{
		`{"success":true,"code":0,"message":"","data":{"total":2,"rows":[{"job_name":"JOB","job_type":"backup","job_status":"Success","start_time":"2026-05-18 05:05:00","finish_time":"2026-05-18 05:40:00"}]}}`,
		fmt.Sprintf(`{"success":true,"code":0,"message":"","data":{"total":2,"rows":[{"job_name":"JOB","job_type":"backup","job_status":"Success","start_time":"%s","finish_time":"%s"}]}}`, recentS, recentF),
	}
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			off := r.URL.Query().Get("offset")
			i, _ := strconv.Atoi(off)
			i /= 200 // страница 200 строк
			calls++
			if i < len(pages) {
				fmt.Fprint(w, pages[i])
				return
			}
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":2,"rows":[]}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if calls < 3 {
		t.Fatalf("страниц истории %d, надо ≥ 2 + пустая", calls)
	}
	if len(rows) != 1 || rows[0].Error != "" {
		t.Fatalf("история не разобрана: %+v", rows)
	}
	if want := recentF; rows[0].Last.Format("2006-01-02 15:04:05") != want {
		t.Fatalf("последняя копия %s, надо %s — старые страницы перебили свежие", rows[0].Last, want)
	}
}

// TestVinchinHistoryPageStyleFallback — консоль игнорирует offset/limit
// (страница 2 совпадает со страницей 1), но page/pageSize работает: агент
// должен заметить игнорирование и дочитать историю другим стилем пагинации.
func TestVinchinHistoryPageStyleFallback(t *testing.T) {
	offsetCalls := 0
	recentS := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04:05") // горизонт 3× (1.0.251): свежие даты относительно момента теста
	recentF := time.Now().Add(-110 * time.Minute).Format("2006-01-02 15:04:05")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			if !r.URL.Query().Has("page") {
				// offset/limit игнорируется: всегда одна и та же первая страница
				offsetCalls++
				fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":2,"rows":[{"job_name":"JOB","job_type":"backup","job_status":"Success","start_time":"2026-05-18 05:05:00","finish_time":"2026-05-18 05:40:00"}]}}`)
				return
			}
			if r.URL.Query().Get("page") == "1" {
				fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":2,"rows":[{"job_name":"JOB","job_type":"backup","job_status":"Success","start_time":"2026-05-18 05:05:00","finish_time":"2026-05-18 05:40:00"}]}}`)
				return
			}
			if r.URL.Query().Get("page") == "2" {
				fmt.Fprintf(w, `{"success":true,"code":0,"message":"","data":{"total":2,"rows":[{"job_name":"JOB","job_type":"backup","job_status":"Success","start_time":"%s","finish_time":"%s"}]}}`, recentS, recentF)
				return
			}
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":2,"rows":[]}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if offsetCalls < 2 {
		t.Fatalf("offset-стиль вызван %d раз — игнорирование не проверялось", offsetCalls)
	}
	if len(rows) != 1 || rows[0].Error != "" {
		t.Fatalf("история не разобрана: %+v", rows)
	}
	if want := recentF; rows[0].Last.Format("2006-01-02 15:04:05") != want {
		t.Fatalf("последняя копия %s, надо %s — стиль page/pageSize не применился", rows[0].Last, want)
	}
}

// TestVinchinDeletedJobsFiltered — история хранит запуски и УДАЛЁННЫХ
// заданий: строки заданий, которых нет в GET /jobs, отбрасываются; при
// недоступном /jobs фильтрации нет (фолбэк на историю как раньше).
func TestVinchinDeletedJobsFiltered(t *testing.T) {
	jobsBroken := false
	recentS := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04:05") // горизонт 3× (1.0.251): свежие даты относительно момента теста
	recentF := time.Now().Add(-110 * time.Minute).Format("2006-01-02 15:04:05")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs":
			if jobsBroken {
				fmt.Fprint(w, `{"success":false,"code":-1,"message":"WEB_ROUTE_ERROR/api/v1/jobs","data":null}`)
				return
			}
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[{"job_name":"LIVE","job_type":"backup","job_status":"Pending"}]}}`)
		case "/api/v1/jobs/history":
			if r.Method == http.MethodGet && r.URL.Query().Has("offset") {
				if r.URL.Query().Get("offset") != "0" {
					fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"rows":[]}}`)
					return
				}
				fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"rows":[`+
					fmt.Sprintf(`{"job_name":"LIVE","job_type":"backup","job_status":"Success","start_time":"%s","finish_time":"%s"},`, recentS, recentF)+
					`{"job_name":"DELETED-OLD","job_type":"backup","job_status":"Failed","start_time":"2026-11-05 20:21:00","finish_time":"2026-11-05 20:40:00"}]}}`)
				return
			}
			fmt.Fprint(w, `{"success":false,"code":-1,"message":"WEB_ROUTE_ERROR/api/v1/jobs/history","data":null}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || !strings.Contains(rows[0].Name, "LIVE") || rows[0].Error != "" {
		t.Fatalf("удалённое DELETED-OLD не отброшено: %+v", rows)
	}
	// /jobs недоступен — фильтрации нет, история как раньше (оба задания)
	jobsBroken = true
	rows = vinchinTaskRows(tt)
	if len(rows) != 2 {
		t.Fatalf("фолбэк без /jobs: источников %d, надо 2 (LIVE и DELETED-OLD): %+v", len(rows), rows)
	}
}

// TestVinchinAllJobsDeleted — вся история от удалённых заданий, в консоли
// только новые задания без запусков: честное состояние, а не «(API)»-ошибка
// опроса и не ложные «устарела».
func TestVinchinAllJobsDeleted(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[{"job_name":"NEW-JOB","job_type":"backup","job_status":"Pending"}]}}`)
		case "/api/v1/jobs/history":
			if r.Method == http.MethodGet && r.URL.Query().Has("offset") {
				if r.URL.Query().Get("offset") != "0" {
					fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"rows":[]}}`)
					return
				}
				fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"rows":[`+
					`{"job_name":"OLD","job_type":"backup","job_status":"Success","start_time":"2026-11-05 20:21:00","finish_time":"2026-11-05 20:40:00"}]}}`)
				return
			}
			fmt.Fprint(w, `{"success":false,"code":-1,"message":"WEB_ROUTE_ERROR/api/v1/jobs/history","data":null}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || rows[0].Error == "" {
		t.Fatalf("нет состояния «все задания удалены»: %+v", rows)
	}
	if !strings.Contains(rows[0].Error, "NEW-JOB") || !strings.Contains(rows[0].Error, "успешных копий ещё не было") {
		t.Fatalf("в сообщении нет текущих заданий и объяснения: %s", rows[0].Error)
	}
}

// TestVinchinRunningSkipped — запущенный прямо сейчас запуск ещё не результат:
// задание не должно показывать «ошибка», пока идёт копирование; статус
// последнего завершённого запуска даёт предыдущая строка истории.
func TestVinchinRunningSkipped(t *testing.T) {
	rows := []map[string]any{
		{"job_name": "DAILY", "job_type": "backup", "job_status": "Running", "start_time": "2026-12-21 05:00:00"},
		{"job_name": "DAILY", "job_type": "backup", "job_status": "Success", "start_time": "2026-12-20 03:00:00", "finish_time": "2026-12-20 03:15:00"},
	}
	out := vinchinJobRows(rows, "Vinchin", "https://localhost", 26)
	if len(out) != 1 {
		t.Fatalf("источников %d, надо 1: %+v", len(out), out)
	}
	if out[0].Result != "Success" {
		t.Fatalf("запущенный запуск принят за ошибку: %+v", out[0])
	}
	if want := "2026-12-20 03:15:00"; out[0].LastRun.Format("2006-01-02 15:04:05") != want {
		t.Fatalf("последний запуск %s, надо %s", out[0].LastRun, want)
	}
}

// TestVinchinHistoryAscendingCap — консоль отдаёт историю «от старых к
// новым» с total в конверте: страница за страницей до конца, свежие запуски
// доходят до панели. Лимит до 1.0.233 (12 страниц × 200 строк = 2400 строк
// на ВСЕ задания суммарно) обрезал хвост истории: при сортировке по
// возрастанию «последняя копия» застревала в начале ноября при исправной
// консоли (реальный случай у клиента: 9 заданий по ежедневной копии).
func TestVinchinHistoryAscendingCap(t *testing.T) {
	const rowsTotal = 3000 // > 2400: старый лимит обязан был обрезать
	base := time.Now().Add(-time.Hour)
	rows := make([]map[string]any, 0, rowsTotal)
	for i := 0; i < rowsTotal; i++ {
		rows = append(rows, map[string]any{
			"jobName":    "DAILY",
			"jobType":    "backup",
			"jobStatus":  "Success",
			"finishTime": base.Add(-time.Duration(rowsTotal-i) * time.Minute).Format("2006-01-02 15:04:05"),
		})
	}
	pages := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			pages++
			off, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			if lim <= 0 {
				lim = 200
			}
			start := off
			if start > rowsTotal {
				start = rowsTotal
			}
			end := off + lim
			if end > rowsTotal {
				end = rowsTotal
			}
			part := rows[start:end]
			b, _ := json.Marshal(map[string]any{"total": rowsTotal, "rows": part})
			fmt.Fprintf(w, `{"success":true,"code":0,"message":"","data":%s}`, b)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	got := vinchinTaskRows(tt)
	if len(got) != 1 {
		t.Fatalf("источников %d, надо 1: %+v", len(got), got)
	}
	// 3000 строк по 200 = 15 страниц; старый лимит останавливался на 12-й
	if pages < 15 {
		t.Fatalf("страниц истории %d — хвост не дочитан", pages)
	}
	// последняя копия — самая свежая строка истории (час назад), а не строка
	// №2400 из середины; сравнение строкой не зависит от часового пояса
	last := rows[rowsTotal-1]["finishTime"].(string)
	if f := got[0].Last.Format("2006-01-02 15:04:05"); f != last {
		t.Fatalf("последняя копия %s, надо %s (хвост истории не дочитан)", f, last)
	}
}

// TestVinchinNewestRun — время самого свежего запуска: пустая история → ноль,
// create_time строки списка заданий за запуск не считается.
func TestVinchinNewestRun(t *testing.T) {
	if !vinchinNewestRun(nil).IsZero() {
		t.Fatal("пустая история — время не нулевое")
	}
	rows := []map[string]any{
		{"jobName": "A", "jobStatus": "Success", "finishTime": "2026-12-01 10:00:00"},
		{"jobName": "A", "jobStatus": "Failed", "finishTime": "2026-12-20 12:30:00"},
		{"jobName": "A", "createTime": "2026-12-25 00:00:00"}, // не запуск
	}
	if got := vinchinNewestRun(rows); !got.Equal(vinchinTime("2026-12-20 12:30:00")) {
		t.Fatalf("новейший запуск %v", got)
	}
}

// TestVinchinPickHist — выбор лучшего стиля пагинации: свежесть важнее
// порядка перебора, при равной свежести — без обрезки и с большим числом строк.
func TestVinchinPickHist(t *testing.T) {
	old := []map[string]any{{"jobName": "A", "jobStatus": "Success", "finishTime": "2026-11-01 10:00:00"}}
	fresh := []map[string]any{{"jobName": "A", "jobStatus": "Success", "finishTime": "2026-12-22 06:40:00"}}
	if got := vinchinPickHist([]vinchinHistCand{{rows: old, label: "старый"}, {rows: fresh, label: "свежий"}}); got.label != "свежий" {
		t.Fatalf("выбран %s, надо свежий", got.label)
	}
	if got := vinchinPickHist([]vinchinHistCand{{rows: fresh, label: "обрезан", truncated: true}, {rows: fresh, label: "полный"}}); got.label != "полный" {
		t.Fatalf("выбран %s, надо полный", got.label)
	}
	many := append([]map[string]any{}, fresh...)
	many = append(many, map[string]any{"jobName": "B", "jobStatus": "Success", "finishTime": "2026-12-22 06:40:00"})
	if got := vinchinPickHist([]vinchinHistCand{{rows: fresh, label: "меньше"}, {rows: many, label: "больше"}}); got.label != "больше" {
		t.Fatalf("выбран %s, надо больше", got.label)
	}
}

// TestVinchinManualCookie — консоль по IP выдаёт BackupSystem с атрибутом
// Domain (стандартный cookiejar его отвергает); рабочая схема zabbix-клиента
// Vinchin 9: кука выхватывается из Set-Cookie вручную и возвращается заголов-
// ком на POST /login и историю. Плюс браузерный User-Agent на каждом запросе.
func TestVinchinManualCookie(t *testing.T) {
	var gotCookie, gotUA []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = append(gotUA, r.Header.Get("User-Agent"))
		gotCookie = append(gotCookie, r.Header.Get("Cookie"))
		switch r.URL.Path {
		case "/login.php":
			// Domain-атрибут на IP-хосте: cookiejar такой НЕ сохранит
			w.Header().Add("Set-Cookie", "BackupSystem=sess123; Domain=127.0.0.1; Path=/; HttpOnly")
			fmt.Fprint(w, "<html>ok</html>")
		case "/api/v1/login":
			w.Header().Set("__token__", "csrf1")
			fmt.Fprint(w, `{"message":1,"data":{"result":1,"access_token":"tok1"}}`)
		case "/api/v1/jobs/history":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[`+
				`{"jobName":"DAILY","jobType":"backup","jobStatus":"Success","finishTime":"`+time.Now().Add(-time.Hour).Format("2006-01-02 15:04:05")+`"}]}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || rows[0].Error != "" || !strings.Contains(rows[0].Name, "DAILY") {
		t.Fatalf("история с ручной сессией не разобрана: %+v", rows)
	}
	if len(gotUA) == 0 || !strings.Contains(gotUA[0], "Mozilla/5.0") {
		t.Fatalf("браузерный User-Agent не отправлен: %v", gotUA)
	}
	if len(gotCookie) < 3 { // login.php (нет), get_time, login, history
		t.Fatalf("запросов меньше ожидаемого: %v", gotCookie)
	}
	if !strings.Contains(gotCookie[len(gotCookie)-1], "BackupSystem=sess123") {
		t.Fatalf("сессия BackupSystem не дошла до последнего запроса: %v", gotCookie[len(gotCookie)-1])
	}
}


// TestVinchinAPIKey — правило с ключом API (1.0.240): все запросы идут с
// заголовком X-API-Key, вход (/login.php, /login) и история заданий не нужны —
// источники берутся из /backup_data/items/list.
func TestVinchinAPIKey(t *testing.T) {
	var sawItems, sawLogin, sawHistory int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Go-сервер канонизирует имена заголовков при чтении: регистр на
		// проводе закреплён отдельным тестом TestVinchinAPIKeyWireCase
		if r.Header.Get("X-Api-Key") != "key-123" {
			t.Errorf("запрос %s без ключа API: %v", r.URL.Path, r.Header)
		}
		switch r.URL.Path {
		case "/api/v1/login", "/login.php":
			sawLogin++
			fmt.Fprint(w, `{}`)
		case "/api/v1/backup_data/items/list":
			sawItems++
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":2,"rows":[`+
				`{"item_name":"vm-app01","module_type_des":"Virtualization","last_time":"`+time.Now().Add(-30*time.Hour).Format("2006-01-02 15:04:05")+`"},`+
				`{"item_name":"vm-db01","last_time":"`+time.Now().Add(-2*time.Hour).Format("2006-01-02 15:04:05")+`"}]}}`)
		case "/api/v1/jobs/history":
			sawHistory++
			fmt.Fprint(w, `{}`)
		default:
			fmt.Fprint(w, `{}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, APIKey: "key-123", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if sawLogin > 0 || sawHistory > 0 {
		t.Fatalf("при ключе API вход и история не нужны: login=%d history=%d", sawLogin, sawHistory)
	}
	if sawItems == 0 {
		t.Fatal("список объектов не запрошен")
	}
	if len(rows) != 2 {
		t.Fatalf("источников %d, надо 2: %+v", len(rows), rows)
	}
	names := ""
	for _, b := range rows {
		names += b.Name + ";"
		if b.Result != "Success" || b.Last.IsZero() {
			t.Fatalf("строка объекта не распознана: %+v", b)
		}
		if b.Path != strings.TrimPrefix(srv.URL, "http://") {
			t.Fatalf("в источнике не адрес консоли: %+v", b)
		}
	}
	if !strings.Contains(names, "vm-db01") || !strings.Contains(names, "vm-app01") {
		t.Fatalf("объекты не в строках: %s", names)
	}
}

// TestVinchinItemsFallback — маршрут /backup_data/items/list отсутствует
// (WEB_ROUTE_ERROR, старая консоль): работа по истории заданий, как в
// версиях до 1.0.240.
func TestVinchinItemsFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/backup_data/items/list":
			fmt.Fprint(w, `{"success":false,"code":"WEB_ROUTE_ERROR","message":"route not found","data":{}}`)
		case "/api/v1/login":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"access_token":"tok"}}`)
		case "/api/v1/jobs/history":
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"total":1,"rows":[`+
				`{"job_name":"DAILY","job_type":"backup","job_status":"Success","finish_time":"`+time.Now().Add(-time.Hour).Format("2006-01-02 15:04:05")+`"}]}}`)
		default:
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{}}`)
		}
	}))
	defer srv.Close()
	tt := report.BackupTask{Name: "Vinchin", Kind: "vinchin", Path: srv.URL, User: "admin", Pass: "pw", MaxAgeHours: 26}
	rows := vinchinTaskRows(tt)
	if len(rows) != 1 || !strings.Contains(rows[0].Name, "DAILY") || rows[0].Result != "Success" {
		t.Fatalf("после отказа списка объектов история не разобрана: %+v", rows)
	}
}


// TestVinchinAPIKeyWireCase — имя заголовка ключа идёт на провод с точным
// регистром X-API-Key (как в рабочем клиенте backupinfo): Header.Set
// канонизировал бы в X-Api-Key, а часть консолей сверяет регистр.
func TestVinchinAPIKeyWireCase(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	raw := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			raw <- ""
			return
		}
		defer conn.Close()
		var b []byte
		buf := make([]byte, 4096)
		for !bytes.Contains(b, []byte("\r\n\r\n")) {
			n, err := conn.Read(buf)
			if n > 0 {
				b = append(b, buf[:n]...)
			}
			if err != nil {
				break
			}
		}
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"))
		raw <- string(b)
	}()
	c := newVinchinClient("http://"+ln.Addr().String(), "", "", "key-123")
	_, _ = c.call(http.MethodPost, "/backup_data/items/list", map[string]any{"offset": 0, "limit": 10})
	select {
	case req := <-raw:
		if !strings.Contains(req, "X-API-Key: key-123") {
			t.Fatalf("в проводе нет заголовка X-API-Key точным регистром: %q", trimStr(req, 400))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("запрос не получен")
	}
}


// TestVinchinConsoleVersion — версия консоли читается из homepage/info:
// две консоли в одной сети различаются по версии в журнале и в карточке
// ошибки. Нет маршрутов — пустая строка, опрос не ломается.
func TestVinchinConsoleVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/homepage/info" {
			fmt.Fprint(w, `{"success":true,"code":0,"message":"","data":{"system_version":"9.0.0.90995"}}`)
			return
		}
		fmt.Fprint(w, `{"success":false,"code":"WEB_ROUTE_ERROR","message":"route not found","data":{}}`)
	}))
	defer srv.Close()
	c := newVinchinClient(srv.URL, "", "", "key-123")
	if v := c.version(); v != "9.0.0.90995" {
		t.Fatalf("версия не определена: %q", v)
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"success":false,"code":"WEB_ROUTE_ERROR","message":"route not found","data":{}}`)
	}))
	defer srv2.Close()
	c2 := newVinchinClient(srv2.URL, "", "", "")
	if v := c2.version(); v != "" {
		t.Fatalf("без маршрутов версия должна быть пустой: %q", v)
	}
}
