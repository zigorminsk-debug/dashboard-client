package admin

// Google Authenticator (TOTP, RFC 6238) для опасных функций агентов
// (1.0.142): вторжение в панель само по себе вреда не делает — вред наносят
// команды, скрипты, файловые передачи, обновления, пауза мониторинга и смена
// настроек. Если администратор включил защиту, такие запросы ждут6-значный
// код из приложения на телефоне. Код действует15 минут (один ввод открывает
// опасные функции на это время),5 неверных попыток — пауза5 минут.
//
// Секрет хранится в Settings.TotpSecret (config.json, как GUIToken) и
// маскируется в settingsJSON; состояние разблокировки — в памяти App.
// Смена и выключение требуют текущий код: с чужого доступа к API ключ не
// подменить. Потерянный секрет снимается только правкой config.json.

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	totpStep      = 30 * time.Second // шаг HMAC-SHA1 по RFC 6238
	totpUnlockTTL = 15 * time.Minute // верный код открывает опасные функции на это время
	totpMaxFails  = 5                // неверных кодов подряд — пауза
	totpLockFor   = 5 * time.Minute
	totpWindow    = 1 // проверяем соседние шаги (±30 с) — поправка часов
)

// totpCode:6-значный код для момента t (HMAC-SHA1, динамическое усечение).
func totpCode(secret string, t time.Time) string {
	sec := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(secret))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(sec)
	if err != nil || len(key) == 0 {
		return ""
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(t.Unix()/int64(totpStep/time.Second)))
	mac := hmac.New(sha1.New, key)
	mac.Write(b[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

// totpVerify: код верен, если совпал с текущим или соседним шагом.
func totpVerify(secret, code string, now time.Time) bool {
	code = strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(code))
	if len(code) != 6 {
		return false
	}
	for d := -totpWindow; d <= totpWindow; d++ {
		if hmac.Equal([]byte(totpCode(secret, now.Add(time.Duration(d)*totpStep))), []byte(code)) {
			return true
		}
	}
	return false
}

// totpNewSecret:20 случайных байт → ключ для Google Authenticator.
func totpNewSecret() (string, error) {
	var b [20]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]), nil
}

// totpURI: ссылка для автодобавления (otpauth://) — показываем как запасной
// вариант рядом с ключом. Пробелы и спецсимволы кодируются: часть
// аутентификаторов не распарсит «otpauth://totp/Zentrix CSL?…» как есть.
func totpURI(secret string) string {
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", "Zentrix CSL")
	v.Set("digits", "6")
	v.Set("period", "30")
	return "otpauth://totp/" + url.PathEscape("Zentrix CSL") + "?" + v.Encode()
}

// totpPath: опасные функции — под код Google Authenticator (запросы не GET;
// включение/выключение/разблокировка сами идут через security/totp).
func totpPath(p string) bool {
	switch {
	case p == "action", p == "settings", p == "firewall", p == "import", p == "quit":
	case p == "audit/reveal", p == "console-users", p == "autoinstall":
	case p == "winupdates/install", p == "update/install", p == "agents/update-all":
	case p == "push/pair", p == "push/remove", p == "push/approve", p == "security/guitoken":
	case p == "remote/allow", p == "remote/users", strings.HasPrefix(p, "remote/users/"):
	case strings.HasPrefix(p, "lan/") && (strings.HasSuffix(p, "/install") || strings.HasSuffix(p, "/install-batch") || strings.HasSuffix(p, "/install-linux")):
	case strings.HasPrefix(p, "transfer/"):
	case p == "security/scripts" || strings.HasPrefix(p, "security/scripts/"):
	case strings.HasPrefix(p, "agents/") && (strings.HasSuffix(p, "/command") ||
		strings.HasSuffix(p, "/vm-off") || strings.HasSuffix(p, "/hw-resetpin")):
	case strings.HasPrefix(p, "clients/") && (strings.HasSuffix(p, "/pause") ||
		strings.HasSuffix(p, "/regenkey") || strings.HasSuffix(p, "/wpi/install")):
	// Изменение карточек клиентов, переназначение инфраструктуры и сброс
	// доверенного SSH-ключа меняют границы доступа и доверия.
	case p == "clients": // только опасные изменения (totpGate → clientrisk.go)
	case strings.HasPrefix(p, "router/") && strings.HasSuffix(p, "/resetkey"):
	case strings.HasPrefix(p, "agents/") && strings.HasSuffix(p, "/assign"):
	case strings.HasPrefix(p, "hosts/") && strings.HasSuffix(p, "/agent"):
	// Фильтры могут скрыть события безопасности; срок хранения влияет
	// на доступность доказательств после инцидента.
	case p == "security/filters" || strings.HasPrefix(p, "security/filters/"):
	case strings.HasPrefix(p, "agents/") && strings.HasSuffix(p, "/seclog-days"):
	// контроль сети: только ослабление (netguard.go → netGuardRiskLocked)
	case p == "security/netguard/cfg":
	default:
		return false
	}
	return true
}

// totpGate: true — можно выполнять; false — ответ401 {totp:true} уже отправлен
// (клиент спросит код и повторит запрос).
func (a *App) totpGate(w http.ResponseWriter, r *http.Request, p string) bool {
	if r.Method == http.MethodGet || !totpPath(p) {
		return true
	}
	a.mu.RLock()
	sec := a.data.Settings.TotpSecret
	until := a.totpUntil
	a.mu.RUnlock()
	if sec == "" {
		return true // защита не включена — как раньше
	}
	if time.Now().Before(until) {
		return true // недавний верный код ещё действует
	}
	if tp := strings.Trim(p, "/"); tp == "clients" || tp == "security/netguard/cfg" {
		// карточка клиента и контроль сети: код нужен только для изменений,
		// ослабляющих защиту (clientrisk.go, netguard.go); тело
		// возвращается обработчику
		body, err := io.ReadAll(io.LimitReader(r.Body, clientBodyMax+1))
		r.Body.Close()
		if err != nil || len(body) > clientBodyMax {
			writeErr(w, http.StatusRequestEntityTooLarge, "слишком большой запрос")
			return false
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		a.mu.RLock()
		var risk []string
		if tp == "clients" {
			risk = a.clientRiskLocked(body)
		} else {
			risk = a.netGuardRiskLocked(body)
		}
		a.mu.RUnlock()
		if len(risk) == 0 {
			return true
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"error": "Опасная операция: введите код Google Authenticator",
		"totp":  true,
	})
	return false
}

// totpTryLocked: проверка кода против secret с защитой от подбора —
// totpMaxFails неверных подряд включают паузу totpLockFor.
func (a *App) totpTryLocked(secret, code string, now time.Time) bool {
	if now.Before(a.totpLock) {
		return false
	}
	if secret != "" && totpVerify(secret, code, now) {
		a.totpFails, a.totpLock = 0, time.Time{}
		return true
	}
	a.totpFails++
	if a.totpFails >= totpMaxFails {
		a.totpFails = 0
		a.totpLock = now.Add(totpLockFor)
	}
	return false
}

// totpFailMsg: причина отказа для администратора (подбор или пауза).
func (a *App) totpFailMsg(now time.Time) string {
	if now.Before(a.totpLock) {
		sec := int(time.Until(a.totpLock).Seconds()) + 1
		return fmt.Sprintf("слишком много неверных кодов — следующая попытка через %d с", sec)
	}
	return fmt.Sprintf("неверный код (осталось попыток до паузы: %d)", totpMaxFails-a.totpFails)
}

// apiTotp: GET — включён ли защита; POST — {action:"new"} подготовить ключ,
// {action:"enable", code} включить его, {action:"disable", code} выключить,
// без action — разблокировать опасные функции на totpUnlockTTL.
func (a *App) apiTotp(w http.ResponseWriter, r *http.Request, m string) {
	if m == "GET" {
		a.mu.RLock()
		en := a.data.Settings.TotpSecret != ""
		a.mu.RUnlock()
		writeJSON(w, map[string]bool{"enabled": en})
		return
	}
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "недостаточно прав") // рабочее место только для просмотра
		return
	}
	var req struct {
		Action string `json:"action"`
		Code   string `json:"code"`
	}
	if r.ContentLength != 0 {
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	sec := a.data.Settings.TotpSecret
	switch req.Action {
	case "new":
		// ключ меняется только текущим кодом — иначе защиту можно
		// подменить своим приложением с чужого доступа к API
		if sec != "" && !a.totpTryLocked(sec, req.Code, now) {
			writeErr(w, 400, a.totpFailMsg(now))
			return
		}
		s, err := totpNewSecret()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		a.totpPending = s
		writeJSON(w, map[string]string{"secret": s, "otpauth": totpURI(s)})
	case "enable":
		if a.totpPending == "" {
			writeErr(w, 400, "нет подготовленного ключа — начните заново")
			return
		}
		if !a.totpTryLocked(a.totpPending, req.Code, now) {
			writeErr(w, 400, a.totpFailMsg(now))
			return
		}
		a.data.Settings.TotpSecret = a.totpPending
		a.totpPending = ""
		a.totpUntil = now.Add(totpUnlockTTL) // код только что введён
		// обязательная настройка после обновления (1.0.149) выполнена
		a.data.Settings.NeedTotp = false
		a.requestSave()
		writeJSON(w, map[string]bool{"enabled": true})
	case "disable":
		if sec == "" {
			writeJSON(w, map[string]bool{"enabled": false})
			return
		}
		if !a.totpTryLocked(sec, req.Code, now) {
			writeErr(w, 400, a.totpFailMsg(now))
			return
		}
		a.data.Settings.TotpSecret = ""
		a.totpUntil, a.totpLock, a.totpFails = time.Time{}, time.Time{}, 0
		a.requestSave()
		writeJSON(w, map[string]bool{"enabled": false})
	default: // разблокировка
		if sec == "" {
			writeJSON(w, map[string]bool{"enabled": false})
			return
		}
		if !a.totpTryLocked(sec, req.Code, now) {
			writeErr(w, 400, a.totpFailMsg(now))
			return
		}
		a.totpUntil = now.Add(totpUnlockTTL)
		writeJSON(w, map[string]bool{"ok": true})
	}
}
