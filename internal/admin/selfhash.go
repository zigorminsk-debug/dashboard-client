package admin

// Проверка самой программы (1.0.193, ответ на вопрос «а если вирус попадёт на
// главный компьютер»): панель сверяет SHA-256 своего exe с подписанным
// SHA256SUMS.txt релиза — так же, как агенты (exehash.go). Если файл панели
// изменён (вирус, троянизация), поднимается критическая тревога «panelhash»:
// она уходит в Telegram и видна в «Обзоре» даже при неактивном интерфейсе —
// вредоносный код не может её скрыть, не заменив всю базу целиком.
//
// Что ещё держит вирус на главном компьютере (см. README «Безопасность →
// Если вирус попал на главный компьютер»): data.json зашифрован DPAPI
// (расшифровать может только процесс того же пользователя), обновления
// принимаются только подписанные Ed25519 (вирус без закрытого ключа на
// флешке не подсунет свою сборку), локальная консоль агентов работает
// только с 127.0.0.1, а вся база паролей клиентов при запуске обновляется
// в агентов по пиннингу TLS — подмена вычислений панели обнаруживается
// exehash-агентов (их файлы тоже сверяются).

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

var (
	selfHashMu     sync.Mutex
	selfHashCached string
	// panelHashSelf заменяется в тестах (у тестового бинарника свой exe)
	panelHashSelf = panelSelfHash
)

// panelSelfHash: SHA-256 исполняемого файла панели ("" — не удалось).
func panelSelfHash() string {
	selfHashMu.Lock()
	defer selfHashMu.Unlock()
	if selfHashCached != "" {
		return selfHashCached
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	selfHashCached = hex.EncodeToString(h.Sum(nil))
	return selfHashCached
}

// checkPanelIntegrity сверяет SHA-256 exe панели с релизом версии ver
// (вызывается, когда суммы релиза загружены — recheckExeHashes).
func (a *App) checkPanelIntegrity(ver string, official map[string]string) {
	if version.Version != ver || !releaseVer.MatchString(ver) || strings.HasPrefix(ver, "0.0.0") {
		return // не этот релиз или разработочная сборка
	}
	h := strings.ToLower(panelHashSelf())
	if h == "" {
		return // файл не прочитан (нет прав): не ложная тревога
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	name := official[h]
	// файл панели в релизе — ZentrixCSL-<ver>.exe (алиас NetMonitor-<ver>.exe);
	// Setup и Agent — другие программы, их хеш у панели быть не должен
	if strings.HasPrefix(name, "ZentrixCSL-") || strings.HasPrefix(name, "NetMonitor-") {
		a.resolveLocked("panelhash", "Файл программы совпадает с официальным релизом v"+ver, true)
		return
	}
	a.logLocked("critical", "", "SHA-256 файла программы не совпадает с релизом v"+ver, "")
	a.raiseLocked(alertSpec{Key: "panelhash", Severity: "critical",
		Title: "Файл программы отличается от официального релиза",
		Message: "SHA-256 исполняемого файла программы (" + h[:16] + "…) отсутствует в подписанном SHA256SUMS.txt релиза v" + ver +
			". Файл ZentrixCSL.exe изменён или заменён — возможно, вредоносной программой. " +
			"Проверьте компьютер антивирусом, переустановите программу из официального релиза и смените ключи агентов и пароли консоли."})
}
