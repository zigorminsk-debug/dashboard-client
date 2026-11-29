// NetMonitor — administrator application: background monitoring of client
// servers and routers with an HTML user interface.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/admin"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

func main() {
	background := flag.Bool("background", false, "запуск в фоне без открытия окна (автозагрузка)")
	dev := flag.Bool("dev", false, "режим разработки: интерфейс на 0.0.0.0 без токена")
	addr := flag.String("listen", "", "адрес интерфейса, например 0.0.0.0:8765")
	dataDir := flag.String("data", "", "папка с данными (по умолчанию %APPDATA%\\NetMonitor)")
	waitPrev := flag.Bool("wait-prev", false, "дождаться завершения предыдущего экземпляра (после обновления)")
	showVersion := flag.Bool("version", false, "показать версию")
	flag.Parse()

	if *showVersion {
		fmt.Println("NetMonitor", version.Version, version.Commit)
		return
	}

	const mutex = `Local\NetMonitorAdminApp`
	single := winapi.SingleInstance(mutex)
	if !single && *waitPrev {
		for i := 0; i < 60 && !single; i++ {
			time.Sleep(500 * time.Millisecond)
			single = winapi.SingleInstance(mutex)
		}
	}
	if !single {
		// Already running: just open the interface of the running copy.
		if !*background {
			openRunning(*dataDir)
		}
		return
	}

	app, err := admin.New(admin.Options{DataDir: *dataDir, Background: *background, Dev: *dev, GUIAddr: *addr})
	if err != nil {
		winapi.MessageBox("NetMonitor", "Ошибка запуска: "+err.Error(), winapi.MbIconError)
		os.Exit(1)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; app.Quit() }()
	if err := app.Run(); err != nil {
		winapi.MessageBox("NetMonitor", "Ошибка: "+err.Error(), winapi.MbIconError)
		os.Exit(1)
	}
}

func openRunning(dir string) {
	if dir == "" {
		dir = admin.DataDir()
	}
	b, err := os.ReadFile(filepath.Join(dir, "data.json"))
	if err != nil {
		return
	}
	var d struct {
		Settings struct {
			GUIPort  int    `json:"guiPort"`
			GUIToken string `json:"guiToken"`
		} `json:"settings"`
	}
	if json.Unmarshal(b, &d) != nil || d.Settings.GUIPort == 0 {
		return
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/?t=%s", d.Settings.GUIPort, d.Settings.GUIToken)
	// reuse the app-window logic of the running instance is not possible from
	// here, so open the same Edge app window profile directly
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		edge := filepath.Join(os.Getenv(env), `Microsoft\Edge\Application\msedge.exe`)
		if _, err := os.Stat(edge); err == nil {
			if winapi.ShellExecute("open", edge, `--app="`+url+`" --user-data-dir="`+filepath.Join(dir, "ui-profile")+`" --window-size=1360,860`, "", 1) == nil {
				return
			}
		}
	}
	winapi.OpenURL(url)
}
