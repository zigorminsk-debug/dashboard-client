// Zentrix CSL — administrator application: background monitoring of client
// servers and routers with an HTML user interface.
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/admin"
	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

func main() {
	background := flag.Bool("background", false, "запуск в фоне без открытия окна (автозагрузка)")
	dev := flag.Bool("dev", false, "режим разработки: интерфейс на 0.0.0.0 без токена")
	addr := flag.String("listen", "", "адрес интерфейса, например 0.0.0.0:8765")
	dataDir := flag.String("data", "", "папка с данными (по умолчанию %APPDATA%\\Zentrix CSL)")
	waitPrev := flag.Bool("wait-prev", false, "дождаться завершения предыдущего экземпляра (после обновления)")
	showVersion := flag.Bool("version", false, "показать версию")
	signKeygen := flag.String("sign-keygen", "", "создать ключ подписи обновлений в папке (флешке)")
	signFile := flag.String("sign", "", "подписать SHA256SUMS.txt релиза (создаёт SHA256SUMS.txt.sig)")
	signKey := flag.String("sign-key", "", "файл ключа подписи (по умолчанию ищется рядом с SHA256SUMS.txt и на флешках)")
	flag.Parse()

	// release signing (docs/RELEASE-SIGNING.md); dragging SHA256SUMS.txt
	// onto ZentrixCSL.exe signs it too
	if *signFile == "" && flag.NArg() == 1 && strings.EqualFold(filepath.Base(flag.Arg(0)), "SHA256SUMS.txt") {
		*signFile = flag.Arg(0)
	}
	if *signKeygen != "" {
		runKeygen(*signKeygen)
		return
	}
	if *signFile != "" {
		runSign(*signFile, *signKey)
		return
	}

	if *showVersion {
		fmt.Println("Zentrix CSL", version.Version, version.Commit)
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
		winapi.MessageBox("Zentrix CSL", "Ошибка запуска: "+err.Error(), winapi.MbIconError)
		os.Exit(1)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { <-sig; app.Quit() }()
	if err := app.Run(); err != nil {
		winapi.MessageBox("Zentrix CSL", "Ошибка: "+err.Error(), winapi.MbIconError)
		os.Exit(1)
	}
}

func runKeygen(dir string) {
	pub, keyPath, err := updater.KeygenFiles(dir)
	if err != nil {
		winapi.MessageBox("Zentrix CSL — ключ подписи", "Ключ не создан: "+err.Error(), winapi.MbIconError)
		os.Exit(1)
	}
	p, _ := updater.ParsePublicKey(pub)
	winapi.MessageBox("Zentrix CSL — ключ подписи", "Ключ подписи обновлений создан.\n\n"+
		"Закрытый ключ: "+keyPath+"\nНикому его не передавайте, храните вне компьютера и сделайте резервную копию: без него новые версии нельзя будет подписать.\n\n"+
		"Открытый ключ (ключ "+updater.KeyID(p)+") — его можно публиковать, отправьте его разработчику. Он сохранён в netmonitor-sign.pub.txt, а из этого окна копируется по Ctrl+C:\n\n"+pub, winapi.MbIconInfo)
	fmt.Println(pub)
}

func runSign(sums, key string) {
	const title = "Zentrix CSL — подпись релиза"
	keyPath, err := updater.FindKeyFile(key, sums)
	if err != nil {
		winapi.MessageBox(title, err.Error(), winapi.MbIconError)
		os.Exit(1)
	}
	sigPath, ver, id, err := updater.SignSumsFile(sums, keyPath)
	if err != nil {
		winapi.MessageBox(title, "Релиз не подписан: "+err.Error(), winapi.MbIconError)
		os.Exit(1)
	}
	msg := "Релиз " + ver + " подписан ключом " + id + ".\n\nФайл подписи: " + sigPath +
		"\n\nЗагрузите в черновик релиза v" + ver + " на GitHub («Edit» → перетащите файл) ТОЛЬКО файл " + filepath.Base(sigPath) +
		" и нажмите «Publish release». Файл ключа " + filepath.Base(keyPath) + " никуда не загружайте — это закрытый ключ, он остаётся только у вас." +
		" Установленные копии обновятся в течение нескольких часов."
	icon := uint32(winapi.MbIconInfo)
	if len(updater.TrustedKeys) > 0 {
		sumsData, _ := os.ReadFile(sums)
		sig, _ := os.ReadFile(sigPath)
		if updater.VerifySums(updater.TrustedKeys, ver, sumsData, sig) != nil {
			msg += "\n\nВНИМАНИЕ: этот ключ не входит в число доверенных ключей этой версии Zentrix CSL — установленные программы такую подпись не примут. Проверьте, тот ли файл ключа выбран."
			icon = winapi.MbIconWarning
		}
	}
	winapi.MessageBox(title, msg, icon)
	fmt.Println(sigPath)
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
			GUIPort     int    `json:"guiPort"`
			GUIToken    string `json:"guiToken"`
			GUITokenEnc string `json:"guiTokenEnc"` // под DPAPI с 1.0.274
		} `json:"settings"`
	}
	if json.Unmarshal(b, &d) != nil || d.Settings.GUIPort == 0 {
		return
	}
	if d.Settings.GUIToken == "" && d.Settings.GUITokenEnc != "" {
		if raw, err := base64.StdEncoding.DecodeString(d.Settings.GUITokenEnc); err == nil {
			if p, err := winapi.Unprotect(raw); err == nil {
				d.Settings.GUIToken = string(p)
			}
		}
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
