package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// WPI (1.0.172): скан папки, персист папки, раздача файлов и установка
// (скачивание + контрольная сумма) — всё, кроме запуска установщика,
// который в Windows-файле.

func TestWpiScanFolder(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	dir := t.TempDir()
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("app1.exe", []byte("MZfake"))
	write("tool.exe", []byte("MZtool"))
	write("setup.msi", []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 1})
	write("readme.txt", []byte("не установщик"))
	write("wpi.json", []byte(`{"programs":[{"file":"app1.exe","name":"Приложение","args":["/S"],"success":[0],"detect":"App One"}]}`))

	progs, notes, err := wpiScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(progs) != 3 {
		t.Fatalf("установщиков: %d (%+v)", len(progs), progs)
	}
	byFile := map[string]wpiProgram{}
	for _, p := range progs {
		byFile[p.File] = p
	}
	app := byFile["app1.exe"]
	if app.Name != "Приложение" || len(app.Args) != 1 || app.Detect != "App One" || app.Success == nil {
		t.Fatalf("wpi.json не применился: %+v", app)
	}
	want := sha256.Sum256([]byte("MZfake"))
	if app.SHA256 != hex.EncodeToString(want[:]) || app.Size != int64(len("MZfake")) {
		t.Fatalf("sha256/size: %s %d", app.SHA256, app.Size)
	}
	if byFile["setup.msi"].Name != "setup" {
		t.Fatalf("имя по умолчанию: %+v", byFile["setup.msi"])
	}
	// exe без тихих аргументов в wpi.json — честное предупреждение
	hasArgsNote := false
	for _, n := range notes {
		if strings.Contains(n, "tool.exe") && strings.Contains(n, "wpi.json") {
			hasArgsNote = true
		}
	}
	if !hasArgsNote {
		t.Fatalf("нет предупреждения про tool.exe: %v", notes)
	}

	// wpi-list: JSON для панели + папка запоминается на диске
	out, err := wpiListCmd(dir)
	if err != nil {
		t.Fatal(err)
	}
	var list wpiListJSON
	if err := json.Unmarshal([]byte(out), &list); err != nil || len(list.Programs) != 3 {
		t.Fatalf("разбор списка: %v %s", err, out)
	}
	if getWPIFolder() != dir {
		t.Fatalf("папка не запомнилась: %q", getWPIFolder())
	}
	b, err := os.ReadFile(wpiFolderFile())
	if err != nil || strings.TrimSpace(string(b)) != dir {
		t.Fatalf("wpi-folder.txt: %v %q", err, b)
	}
}

func TestWpiScanBadJSONStillLists(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.exe"), []byte("MZa"), 0o644)
	os.WriteFile(filepath.Join(dir, "wpi.json"), []byte("{так не json"), 0o644)
	progs, notes, err := wpiScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(progs) != 1 || len(notes) == 0 || !strings.Contains(notes[0], "wpi.json") {
		t.Fatalf("программы: %d, notes: %v", len(progs), notes)
	}
}

func TestServeWPIFile(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	dir := t.TempDir()
	content := []byte("MZ installer bytes")
	if err := os.WriteFile(filepath.Join(dir, "app.exe"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("нет"), 0o644)
	if err := setWPIFolder(dir); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	serveWPIFile(rec, "app.exe")
	if rec.Code != 200 || rec.Body.Len() != len(content) {
		t.Fatalf("отдача: %d %d", rec.Code, rec.Body.Len())
	}
	// только базовое имя и только установщики: ничего лишнего
	for _, name := range []string{"../config.json", "..%2Fconfig.json", "secret.txt", "a/b.exe", "app.txt", ""} {
		rec := httptest.NewRecorder()
		serveWPIFile(rec, name)
		if rec.Code == 200 {
			t.Fatalf("пусть %q отдан", name)
		}
	}
	// без папки — отказ с подсказкой, не паника
	wpiMu.Lock()
	saved, loaded := wpiFolder, wpiLoaded
	wpiFolder, wpiLoaded = "", true
	wpiMu.Unlock()
	rec = httptest.NewRecorder()
	serveWPIFile(rec, "app.exe")
	if rec.Code == 200 || !strings.Contains(rec.Body.String(), "обновите список") {
		t.Fatalf("пустая папка: %d %s", rec.Code, rec.Body.String())
	}
	wpiMu.Lock()
	wpiFolder, wpiLoaded = saved, loaded
	wpiMu.Unlock()
}

func TestSwInstallDownloadAndVerify(t *testing.T) {
	t.Setenv("NM_AGENT_DIR", t.TempDir())
	body := []byte("MZ program")
	sum := sha256.Sum256(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/wpi/file/app.exe" {
			http.NotFound(w, r)
			return
		}
		w.Write(body) // nolint:errcheck
	}))
	defer srv.Close()

	old := wpRun
	wpRun = func(path string, args []string) (int, string, error) { return 0, "", nil }
	defer func() { wpRun = old }()

	mk := func(mut func(*wpSpec)) string {
		sp := wpSpec{
			URL: srv.URL + "/api/v1/wpi/file/app.exe", File: "app.exe",
			SHA256: hex.EncodeToString(sum[:]), Name: "Приложение", Detect: "Приложение",
		}
		if mut != nil {
			mut(&sp)
		}
		b, _ := json.Marshal(map[string]interface{}{"programs": []wpSpec{sp}})
		return string(b)
	}

	out, err := swInstall(mk(nil), nil)
	if err != nil {
		t.Fatalf("установка: %v (%s)", err, out)
	}
	if !strings.Contains(out, "✓ Приложение") || !strings.Contains(out, "установлено") {
		t.Fatalf("строка результата: %s", out)
	}

	// файл изменился после списка — честная ошибка, не «примерно то же»
	out, err = swInstall(mk(func(sp *wpSpec) { sp.SHA256 = strings.Repeat("0", 64) }), nil)
	if err == nil || !strings.Contains(out, "изменился") {
		t.Fatalf("контрольная сумма: err=%v out=%s", err, out)
	}
	// не установщик (нет MZ)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("это не exe")) // nolint:errcheck
	}))
	defer other.Close()
	out, err = swInstall(mk(func(sp *wpSpec) {
		sp.URL = other.URL + "/x"
		sp.SHA256 = func() string { s := sha256.Sum256([]byte("это не exe")); return hex.EncodeToString(s[:]) }()
		sp.Detect = ""
	}), nil)
	if err == nil || !strings.Contains(out, "MZ") {
		t.Fatalf("сигнатура: err=%v out=%s", err, out)
	}
	// мусор вместо спеки
	if _, err := swInstall("не json", nil); err == nil {
		t.Fatal("мусор в аргументе должен отклоняться")
	}
}
