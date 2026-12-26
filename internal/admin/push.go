package admin

// Пуш-уведомления на телефон (1.0.267, просьба владельца: «получать
// уведомления на телефон Андроид об ошибках, используя пуш от Гугл, не
// ослабив безопасность программы»; «отправку ошибок можно не обезличивать»;
// «чекбоксы событий, которые будут пушиться, чтобы приходили только самые
// важные»; VPN — WireGuard).
//
// Схема — стандартный Web Push (internal/webpush): Chrome на Android получает
// пуш через Google FCM, но
//   - текст шифруется от панели до телефона (RFC 8291): Google видит только
//     зашифрованный блок, его размер и время;
//   - аккаунта Firebase и ключей Google нет: панель сама создаёт ключевую
//     пару VAPID, закрытый ключ хранится под DPAPI;
//   - панель только отправляет исходящие запросы на fcm.googleapis.com:443 —
//     ничего не пробрасывается в интернет.
//
// Подключение телефона — через отдельный HTTPS-порт «телефона» (8767),
// доступный из офисной сети и по WireGuard. Chrome включает пуш только на
// странице с доверенным сертификатом, поэтому панель создаёт свой корневой
// сертификат (CA), который один раз ставится на телефон. CA ограничен
// (X.509 Name Constraints): удостоверяет ТОЛЬКО IP-адреса локальных сетей и
// VPN — даже с украденным ключом им нельзя подделать для телефона Google,
// банк или любой сайт в интернете. Порт агентов (8766) не трогается: агенты
// «пришпилены» к отпечатку его сертификата.
//
// Безопасность подключения: телефон подключается по одноразовому коду из
// QR в панели (15 минут, 128 бит); получает свой токен (в базе — только
// SHA-256). Адрес подписки — только службы браузеров (webpush.AllowedEndpoint,
// защита от SSRF). Каждое новое устройство — в журнал и Telegram; список
// устройств виден, любое отключается кнопкой. С телефона по токену доступен
// только просмотр активных тревог (по нажатию на пуш) — менять ничего нельзя.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/webpush"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// PushSettings — настройки пушей (Settings.Push). Меняются только на
// /api/push*: apiSaveSettings сохраняет старые, settingsJSON не отдаёт.
type PushSettings struct {
	Enabled   bool   `json:"enabled"`
	Port      int    `json:"port,omitempty"`
	Names     string `json:"names,omitempty"`     // доп. IP для сертификата (WireGuard и т.п.)
	Warning   bool   `json:"warning,omitempty"`   // присылать и «ВАЖНО»
	Recovered bool   `json:"recovered,omitempty"` // присылать «восстановлено»
	// Cats — включённые группы событий (push_cats.go); пока CatsSet не
	// выставлен — только «Ошибки серверов» (1.0.269).
	Cats    []string `json:"cats,omitempty"`
	CatsSet bool     `json:"catsSet,omitempty"`
	// Approve — опасные действия (команды агентам, установка программ,
	// настройки, доступ рабочих мест, новый телефон) выполняются только
	// после «Разрешить» на подключённом телефоне (phoneapprove.go, 1.0.274).
	Approve bool `json:"approve,omitempty"`

	VAPIDEnc string       `json:"vapidEnc,omitempty"` // закрытый ключ VAPID под DPAPI
	VAPIDPub string       `json:"vapidPub,omitempty"`
	CAKeyEnc string       `json:"caKeyEnc,omitempty"` // ключ CA под DPAPI
	CACert   string       `json:"caCert,omitempty"`   // PEM
	Devices  []PushDevice `json:"devices,omitempty"`
}

// PushDevice — подключённый телефон.
type PushDevice struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Endpoint  string    `json:"endpoint"`
	P256dh    string    `json:"p256dh"`
	AuthEnc   string    `json:"authEnc"`   // секрет подписки под DPAPI
	TokenHash string    `json:"tokenHash"` // SHA-256 токена телефона
	Created   time.Time `json:"created"`
	LastOK    time.Time `json:"lastOk,omitempty"`
	LastErr   string    `json:"lastErr,omitempty"`
	LastSeen  time.Time `json:"lastSeen,omitempty"`
}

// pushState — состояние в памяти (App.push, под a.mu).
type pushState struct {
	srv       *http.Server
	err       string    // ошибка запуска порта телефона
	ips       []string  // адреса в сертификате
	pairCode  string    // одноразовый код подключения
	pairUntil time.Time //
	pairBad   int       // неверных попыток с текущим кодом
	key       *webpush.VAPIDKey
	keyEnc    string // VAPIDEnc, из которого разобран key
	relayGen  int    // поколение запуска точки подключения (push_relay.go)
}

const (
	pushDefaultPort = 8767
	pushSubject     = "https://github.com/zigorminsk-debug/dashboard-client"
	pushPairTTL     = 15 * time.Minute
	pushMaxDevices  = 20
)

// pushHTTP: без перехода по редиректам — запрос уходит только на адрес
// подписки, прошедший webpush.AllowedEndpoint.
var pushHTTP = &http.Client{Timeout: 15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// pushPrivateNets — сети, которые удостоверяет CA телефона (Name
// Constraints) и с которых брандмауэр пускает на порт телефона.
var pushPrivateNets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"}

func pushNets() []*net.IPNet {
	out := make([]*net.IPNet, 0, len(pushPrivateNets))
	for _, s := range pushPrivateNets {
		_, n, _ := net.ParseCIDR(s)
		out = append(out, n)
	}
	return out
}

func pushPrivateIP(ip net.IP) bool {
	for _, n := range pushNets() {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// pushParseNames: доп. адреса через запятую/пробел — только IP локальных
// сетей и VPN (иначе CA с ограничением имён их не удостоверит).
func pushParseNames(s string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		ip := net.ParseIP(f)
		if ip == nil || !pushPrivateIP(ip) {
			return nil, fmt.Errorf("«%s»: нужен IP-адрес локальной сети или VPN (10.x, 172.16–31.x, 192.168.x, 100.64–127.x)", f)
		}
		out = append(out, ip.String())
	}
	return out, nil
}

// Группы событий: push_cats.go.

// ---------------------------------------------------------------- ключи и сертификаты

// pushKeyLocked — ключ VAPID (создаётся при первом включении). Если ключ не
// расшифровывается (данные перенесены на другой компьютер — DPAPI), создаётся
// новый, а подписки сбрасываются: со старым ключом служба их не примет.
func (a *App) pushKeyLocked() (*webpush.VAPIDKey, error) {
	p := &a.data.Settings.Push
	if a.push.key != nil && a.push.keyEnc == p.VAPIDEnc && p.VAPIDEnc != "" {
		return a.push.key, nil
	}
	if p.VAPIDEnc != "" {
		if raw := unprotect(p.VAPIDEnc); raw != "" {
			if k, err := webpush.ParseVAPID(raw); err == nil {
				a.push.key, a.push.keyEnc = k, p.VAPIDEnc
				return k, nil
			}
		}
		if len(p.Devices) > 0 {
			a.logLocked("warning", "", "📱 Пуш: ключ не расшифрован — телефоны нужно подключить заново",
				"Данные перенесены на другой компьютер или учётную запись Windows: ключ пуш-уведомлений создан заново, прежние подключения телефонов сброшены.")
			p.Devices = nil
		}
	}
	priv, pub, err := webpush.GenerateVAPID()
	if err != nil {
		return nil, err
	}
	enc := protect(priv)
	if enc == "" {
		return nil, errors.New("не удалось зашифровать ключ (DPAPI)")
	}
	k, err := webpush.ParseVAPID(priv)
	if err != nil {
		return nil, err
	}
	p.VAPIDEnc, p.VAPIDPub = enc, pub
	a.push.key, a.push.keyEnc = k, enc
	a.requestSave()
	return k, nil
}

// pushCALocked — корневой сертификат телефона (10 лет, Name Constraints).
func (a *App) pushCALocked() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	p := &a.data.Settings.Push
	if p.CACert != "" && p.CAKeyEnc != "" {
		if cert, key, err := parsePushCA(p.CACert, unprotect(p.CAKeyEnc)); err == nil && time.Now().Before(cert.NotAfter.Add(-30*24*time.Hour)) {
			return cert, key, nil
		}
		a.logLocked("warning", "", "📱 Пуш: сертификат телефона создан заново",
			"Прежний не расшифрован (данные перенесены на другой компьютер) или истекает. Установите на телефоны новый сертификат: Настройки → «📱 Пуш на телефон» → «Сертификат».")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	host, _ := os.Hostname()
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Zentrix CSL — телефон (" + host + ")", Organization: []string{"Zentrix CSL"}},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		// только адреса локальных сетей и VPN; DNS-имён нет вообще
		// (разрешён лишь несуществующий домен .invalid) — CA не может
		// удостоверить ни один сайт интернета
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"zentrix.invalid"},
		PermittedIPRanges:           pushNets(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	enc := protect(string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})))
	if enc == "" {
		return nil, nil, errors.New("не удалось зашифровать ключ сертификата (DPAPI)")
	}
	p.CACert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	p.CAKeyEnc = enc
	a.requestSave()
	cert, _ := x509.ParseCertificate(der)
	return cert, key, nil
}

func parsePushCA(certPEM, keyPEM string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, _ := pem.Decode([]byte(certPEM))
	kb, _ := pem.Decode([]byte(keyPEM))
	if cb == nil || kb == nil {
		return nil, nil, errors.New("нет сертификата или ключа")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

// pushLocalIPs — адреса этого компьютера в локальных сетях и VPN.
func pushLocalIPs() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, ad := range addrs {
		n, ok := ad.(*net.IPNet)
		if !ok || n.IP.IsLoopback() || n.IP.IsLinkLocalUnicast() || !pushPrivateIP(n.IP) {
			continue
		}
		out = append(out, n.IP.String())
	}
	return out
}

// pushLeaf — сертификат порта телефона: только IP (локальные + доп.),
// подписан CA; создаётся при каждом запуске порта, ключ только в памяти.
func pushLeaf(ca *x509.Certificate, caKey *ecdsa.PrivateKey, ips []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	der, err := pushSignLeaf(ca, caKey, &key.PublicKey, ips)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: key}, nil
}

// pushSignLeaf подписывает сертификат порта телефона для открытого ключа
// pub (сервер — свой; рабочее место — присланный, push_relay.go).
func pushSignLeaf(ca *x509.Certificate, caKey *ecdsa.PrivateKey, pub *ecdsa.PublicKey, ips []string) ([]byte, error) {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Zentrix CSL phone", Organization: []string{"Zentrix CSL"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 0, 397),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if tpl.NotAfter.After(ca.NotAfter) {
		tpl.NotAfter = ca.NotAfter
	}
	for _, s := range ips {
		if ip := net.ParseIP(s); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		}
	}
	return x509.CreateCertificate(rand.Reader, tpl, ca, pub, caKey)
}

func pushCAFingerprint(certPEM string) string {
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		return ""
	}
	sum := sha256.Sum256(b.Bytes)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// ---------------------------------------------------------------- порт телефона

// restartPushServer (пере)запускает HTTPS-порт телефона. Без a.mu.
func (a *App) restartPushServer() {
	a.mu.Lock()
	old := a.push.srv
	a.push.srv, a.push.err, a.push.ips = nil, "", nil
	p := a.data.Settings.Push
	a.mu.Unlock()
	if old != nil {
		old.Close()
	}
	if !p.Enabled {
		return
	}
	fail := func(msg string) {
		a.mu.Lock()
		a.push.err = msg
		a.logLocked("warning", "", "📱 Пуш: порт телефона не запущен", msg)
		a.mu.Unlock()
	}
	a.mu.Lock()
	_, kerr := a.pushKeyLocked()
	ca, caKey, cerr := a.pushCALocked()
	a.mu.Unlock()
	if kerr != nil || cerr != nil {
		fail(fmt.Sprintf("ключи: %v %v", kerr, cerr))
		return
	}
	extra, _ := pushParseNames(p.Names)
	ips := uniqStrings(append(pushLocalIPs(), extra...))
	if len(ips) == 0 {
		fail("у компьютера нет адреса локальной сети — укажите IP (например WireGuard) в «Дополнительные адреса»")
		return
	}
	leaf, err := pushLeaf(ca, caKey, ips)
	if err != nil {
		fail("сертификат: " + err.Error())
		return
	}
	port := p.Port
	if port <= 0 {
		port = pushDefaultPort
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		fail(fmt.Sprintf("порт %d: %v", port, err))
		return
	}
	ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12})
	srv := &http.Server{Handler: a.pushHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	a.mu.Lock()
	a.push.srv, a.push.ips = srv, ips
	a.mu.Unlock()
	log.Printf("Порт телефона (пуш): %d, адреса: %s", port, strings.Join(ips, ", "))
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("push server: %v", err)
		}
	}()
}

func uniqStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// pushFiles — страница телефона (web/m): тип содержимого задан явно —
// реестр Windows иногда отдаёт .js как text/plain, и Chrome отказывается
// регистрировать service worker.
var pushFiles = map[string][2]string{
	"/m/":       {"web/m/index.html", "text/html; charset=utf-8"},
	"/m/m.js":   {"web/m/m.js", "text/javascript; charset=utf-8"},
	"/m/sw.js":  {"web/m/sw.js", "text/javascript; charset=utf-8"},
	"/m/m.css":  {"web/m/m.css", "text/css; charset=utf-8"},
	"/m/m.json": {"web/m/m.json", "application/manifest+json"},
}

func (a *App) pushHandler() http.Handler {
	return pushPhoneHandler(a.pushPhoneAPI, a.pushServeCA)
}

// pushPhoneHandler — страница телефона: на сервере API обслуживает сам
// сервер, на рабочем месте — пересылка на сервер (push_relay.go).
func pushPhoneHandler(apiFn func(http.ResponseWriter, *http.Request, string), caFn func(http.ResponseWriter)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// служебные заголовки рабочего места не принимаются от телефона
		r.Header.Del("X-NM-Role")
		r.Header.Del("X-NM-User")
		r.Header.Del("X-NM-UID")
		r.Header.Del("X-Push-Phone-IP")
		securityHeaders(w, "'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		path := r.URL.Path
		switch {
		case strings.HasPrefix(path, "/m/api/"):
			w.Header().Set("Cache-Control", "no-store")
			apiFn(w, r, strings.TrimPrefix(path, "/m/api/"))
		case path == "/m/ca.crt" && r.Method == "GET":
			caFn(w)
		case path == "/m/icon.png" && r.Method == "GET":
			w.Header().Set("Content-Type", "image/png")
			w.Write(favicon)
		case r.Method == "GET" && pushFiles[path][0] != "":
			f := pushFiles[path]
			b, err := fs.ReadFile(webFS, f[0])
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", f[1])
			w.Header().Set("Cache-Control", "no-cache")
			if path == "/m/sw.js" {
				w.Header().Set("Service-Worker-Allowed", "/m/")
			}
			w.Write(b)
		case path == "/" || path == "/m" || path == "/index.html":
			http.Redirect(w, r, "/m/", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})
}

func (a *App) pushServeCA(w http.ResponseWriter) {
	a.mu.RLock()
	certPEM := a.data.Settings.Push.CACert
	a.mu.RUnlock()
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		writeErr(w, 404, "сертификат ещё не создан — включите пуш в настройках панели")
		return
	}
	// application/x-x509-ca-cert — Android предлагает установить как «Сертификат ЦС»
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="zentrix-csl-phone-ca.crt"`)
	w.Write(b.Bytes)
}

// ---------------------------------------------------------------- API телефона

func tokenHash(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// pushDeviceLocked — устройство по токену из заголовка X-Push-Token.
func (a *App) pushDeviceLocked(r *http.Request) *PushDevice {
	tok := r.Header.Get("X-Push-Token")
	if len(tok) < 20 {
		return nil
	}
	h := tokenHash(tok)
	for i := range a.data.Settings.Push.Devices {
		d := &a.data.Settings.Push.Devices[i]
		if subtle.ConstantTimeCompare([]byte(d.TokenHash), []byte(h)) == 1 {
			return d
		}
	}
	return nil
}

type pushSubReq struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
	P256dh   string `json:"p256dh"`
	Auth     string `json:"auth"`
}

func validSub(q pushSubReq) error {
	if err := webpush.AllowedEndpoint(q.Endpoint); err != nil {
		return err
	}
	if len(q.Endpoint) > 1024 {
		return errors.New("слишком длинный адрес подписки")
	}
	k, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(q.P256dh, "="))
	if err != nil || len(k) != 65 || k[0] != 4 {
		return errors.New("неверный ключ подписки")
	}
	s, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(q.Auth, "="))
	if err != nil || len(s) != 16 {
		return errors.New("неверный секрет подписки")
	}
	return nil
}

func (a *App) pushPhoneAPI(w http.ResponseWriter, r *http.Request, p string) {
	// маркер: ответ API телефона (рабочее место отличает «телефон отключён»
	// от «рабочее место не пустили на сервер», push_relay.go)
	w.Header().Set("X-Zentrix-Phone", "1")
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	switch {
	case p == "key" && r.Method == "GET":
		a.mu.Lock()
		_, err := a.pushKeyLocked()
		pub := a.data.Settings.Push.VAPIDPub
		a.mu.Unlock()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]string{"key": pub})
	case p == "pair" && r.Method == "POST":
		var q pushSubReq
		if err := readJSON(r, &q); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if err := validSub(q); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		a.mu.Lock()
		ps := &a.push
		ok := ps.pairCode != "" && time.Now().Before(ps.pairUntil) &&
			subtle.ConstantTimeCompare([]byte(ps.pairCode), []byte(strings.TrimSpace(q.Code))) == 1
		if !ok {
			if ps.pairCode != "" {
				if ps.pairBad++; ps.pairBad >= 10 {
					ps.pairCode = "" // перебор — код сгорает
				}
			}
			a.mu.Unlock()
			writeErr(w, 403, "код подключения неверный или устарел — в панели нажмите «📱 Подключить телефон» ещё раз")
			return
		}
		ps.pairCode = "" // одноразовый
		st := &a.data.Settings.Push
		if len(st.Devices) >= pushMaxDevices {
			a.mu.Unlock()
			writeErr(w, 400, "подключено слишком много устройств — отключите ненужные в панели")
			return
		}
		name := strings.TrimSpace(q.Name)
		if name == "" {
			name = "Телефон"
		}
		name = trimRunes(name, 60)
		tok := randToken(32)
		dev := PushDevice{ID: newID(), Name: name, Endpoint: q.Endpoint, P256dh: q.P256dh, AuthEnc: protect(q.Auth),
			TokenHash: tokenHash(tok), Created: time.Now(), LastSeen: time.Now()}
		if dev.AuthEnc == "" {
			a.mu.Unlock()
			writeErr(w, 500, "не удалось зашифровать подписку (DPAPI)")
			return
		}
		st.Devices = append(st.Devices, dev)
		where, _, _ := net.SplitHostPort(r.RemoteAddr)
		// через рабочее место (push_relay.go): X-NM-User выставляет только
		// remoteHandler после проверки ключа рабочего места
		if ws, _ := url.QueryUnescape(r.Header.Get("X-NM-User")); ws != "" {
			where = trimRunes(r.Header.Get("X-Push-Phone-IP"), 64) + " через рабочее место «" + ws + "»"
		}
		a.logLocked("warning", "", "📱 Подключён телефон для пуш-уведомлений: "+name,
			"Адрес: "+where+". Если это не вы — отключите устройство: Настройки → «📱 Пуш на телефон».")
		if a.data.Settings.TelegramEnabled {
			go a.sendTelegram("📱 К Zentrix CSL подключён телефон для пуш-уведомлений: <b>"+html.EscapeString(name)+"</b> (адрес "+html.EscapeString(where)+"). Если это не вы — отключите его в настройках панели.", nil, false)
		}
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, map[string]string{"token": tok, "id": dev.ID, "name": name})
	default:
		a.mu.Lock()
		d := a.pushDeviceLocked(r)
		if d == nil {
			a.mu.Unlock()
			writeErr(w, 401, "телефон не подключён или отключён в панели")
			return
		}
		d.LastSeen = time.Now()
		id, name := d.ID, d.Name
		a.mu.Unlock()
		switch {
		case p == "alerts" && r.Method == "GET":
			writeJSON(w, a.pushAlerts(r.URL.Query().Get("all") == "1"))
		case p == "act" && r.Method == "POST":
			a.pushPhoneAct(w, r, name)
		case p == "approvals" && r.Method == "GET":
			writeJSON(w, a.approvalsPending()) // phoneapprove.go
		case p == "approve" && r.Method == "POST":
			a.phoneDecide(w, r, name)
		case p == "test" && r.Method == "POST":
			res := a.pushTest(id)
			writeJSON(w, res)
		case p == "resub" && r.Method == "POST":
			var q pushSubReq
			if err := readJSON(r, &q); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			if err := validSub(q); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			enc := protect(q.Auth)
			a.mu.Lock()
			for i := range a.data.Settings.Push.Devices {
				if d := &a.data.Settings.Push.Devices[i]; d.ID == id && enc != "" {
					d.Endpoint, d.P256dh, d.AuthEnc, d.LastErr = q.Endpoint, q.P256dh, enc, ""
				}
			}
			a.mu.Unlock()
			a.requestSave()
			writeJSON(w, map[string]bool{"ok": true})
		case p == "unpair" && r.Method == "POST":
			a.pushRemove(id, "телефон отключил уведомления сам: "+name)
			writeJSON(w, map[string]bool{"ok": true})
		default:
			writeErr(w, 404, "нет такого метода")
		}
	}
}

// pushAlerts — активные тревоги для экрана телефона: по умолчанию только
// группы, выбранные для пушей (all — все).
func (a *App) pushAlerts(all bool) map[string]interface{} {
	a.mu.RLock()
	defer a.mu.RUnlock()
	ps := a.data.Settings.Push
	titles := map[string]string{}
	for _, c := range pushCats() {
		titles[c.ID] = c.Title
	}
	type row struct {
		ID       string    `json:"id"`
		Title    string    `json:"title"`
		Message  string    `json:"message"`
		Severity string    `json:"severity"`
		Client   string    `json:"client,omitempty"`
		Since    time.Time `json:"since"`
		Acked    bool      `json:"acked,omitempty"`
		TakenBy  string    `json:"takenBy,omitempty"`
		Call     bool      `json:"call,omitempty"`
		Cat      string    `json:"cat"`
	}
	out := []row{}
	total := 0
	for _, al := range a.alerts {
		if !al.Active || al.Approved {
			continue
		}
		total++
		cat := a.pushCatOfLocked(al)
		if !all && !pushWanted(ps, cat, al.Severity, false) {
			continue
		}
		out = append(out, row{al.ID, al.Title, trimRunes(al.Message, 2000), al.Severity, a.clientName(al.ClientID), al.Since, al.Acked, al.TakenBy, strings.HasPrefix(al.Key, "call:"), titles[cat]})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Severity == "critical") != (out[j].Severity == "critical") {
			return out[i].Severity == "critical"
		}
		return out[i].Since.After(out[j].Since)
	})
	if len(out) > 200 {
		out = out[:200]
	}
	return map[string]interface{}{"alerts": out, "total": total, "all": all, "time": time.Now()}
}

// pushPhoneAct — кнопки тревоги на телефоне (1.0.269): «Подтвердить» —
// как в панели (заявка — подтверждение; тревога — подтверждение и
// легитимация сработки для всех клиентов, legit.go), «Закрыть» — одобрить
// только эту сработку («✅ ОК», повтор после исчезновения проблемы
// появится заново), «Выполнено» — заявка обработана.
func (a *App) pushPhoneAct(w http.ResponseWriter, r *http.Request, device string) {
	var q struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	}
	if err := readJSON(r, &q); err != nil || q.ID == "" {
		writeErr(w, 400, "не указана тревога")
		return
	}
	a.mu.RLock()
	var al *Alert
	for _, x := range a.alerts {
		if x.ID == q.ID && x.Active {
			al = x
			break
		}
	}
	var title string
	call := false
	if al != nil {
		title, call = al.Title, strings.HasPrefix(al.Key, "call:")
	}
	a.mu.RUnlock()
	if al == nil {
		writeErr(w, 404, "тревога уже закрыта")
		return
	}
	closed := 0
	var what string
	switch {
	case q.Action == "ack":
		a.Ack(q.ID)
		what = "подтверждена заявка"
		if !call {
			a.mu.Lock()
			closed, _ = a.legitimizeAlertLocked(q.ID)
			a.mu.Unlock()
			what = "сработка подтверждена для всех клиентов"
		}
	case q.Action == "close" && !call:
		a.Approve(q.ID)
		what = "тревога закрыта (одобрена эта сработка)"
	case q.Action == "done" && call:
		if !a.CloseCall(q.ID) {
			writeErr(w, 404, "активная заявка не найдена")
			return
		}
		what = "заявка выполнена"
	default:
		writeErr(w, 400, "неизвестное действие")
		return
	}
	a.mu.Lock()
	a.logLocked("info", "", "📱 С телефона «"+device+"»: "+what, trimRunes(title, 200))
	a.mu.Unlock()
	writeJSON(w, map[string]interface{}{"ok": true, "closed": closed})
}

// ---------------------------------------------------------------- отправка

type pushTarget struct {
	ID, Name, Endpoint, P256dh, Auth string
}

// pushPayload — содержимое уведомления (полный текст: «отправку ошибок
// можно не обезличивать»), не больше 3000 байт.
func pushPayload(al *Alert, client string, recovered, silent bool) []byte {
	label := "🟡 ВАЖНО"
	switch {
	case recovered:
		label = "✅ Восстановлено"
	case strings.HasPrefix(al.Key, "call:"):
		label = "📞 Заявка"
	case al.Severity == "critical":
		label = "🔴 КРИТИЧНО"
	}
	title := label
	if client != "" {
		title += " · " + client
	}
	msg := trimRunes(al.Message, 700)
	for {
		m := map[string]interface{}{
			"title": trimRunes(title, 120), "body": trimRunes(al.Title, 300) + "\n" + msg,
			"tag": al.ID, "id": al.ID, "sev": al.Severity, "rec": recovered, "silent": silent,
			"url": "/m/#a=" + al.ID,
		}
		b, _ := json.Marshal(m)
		if len(b) <= 3000 || msg == "" {
			return b
		}
		r := []rune(msg)
		msg = string(r[:len(r)*2/3]) + "…"
		if len(r) < 10 {
			msg = ""
		}
	}
}

// pushSendLocked — из notifyLocked: тревога прошла чекбоксы → пуш на все
// подключённые телефоны (асинхронно).
func (a *App) pushSendLocked(al *Alert, recovered bool) {
	p := a.data.Settings.Push
	if !p.Enabled || len(p.Devices) == 0 || !pushWanted(p, a.pushCatOfLocked(al), al.Severity, recovered) {
		return
	}
	key, err := a.pushKeyLocked()
	if err != nil {
		return
	}
	silent := !strings.HasPrefix(al.Key, "call:") && a.quietForLocked(al.ClientID)
	payload := pushPayload(al, a.clientName(al.ClientID), recovered, silent)
	urg, ttl := "normal", 6*time.Hour
	if al.Severity == "critical" && !recovered || strings.HasPrefix(al.Key, "call:") && !recovered {
		urg, ttl = "high", 24*time.Hour
	}
	targets := a.pushTargetsLocked("")
	go a.pushDeliver(key, targets, webpush.Message{Payload: payload, Urgency: urg, TTL: ttl, Topic: pushTopic(al.ID)})
}

// pushTopic: Topic — до 32 символов base64url (сообщение заменяет ещё не
// доставленное с тем же Topic: «восстановлено» заменит «авария»).
func pushTopic(id string) string {
	var b strings.Builder
	for _, r := range id {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) > 32 {
		s = s[:32]
	}
	return s
}

func (a *App) pushTargetsLocked(onlyID string) []pushTarget {
	var out []pushTarget
	for _, d := range a.data.Settings.Push.Devices {
		if onlyID != "" && d.ID != onlyID {
			continue
		}
		out = append(out, pushTarget{d.ID, d.Name, d.Endpoint, d.P256dh, unprotect(d.AuthEnc)})
	}
	return out
}

type pushResult struct {
	Name string `json:"name"`
	OK   bool   `json:"ok"`
	Err  string `json:"err,omitempty"`
}

// pushDeliver отправляет сообщение каждому телефону и записывает итог.
// Без a.mu (вызывается в goroutine).
func (a *App) pushDeliver(key *webpush.VAPIDKey, targets []pushTarget, m webpush.Message) []pushResult {
	var res []pushResult
	for _, t := range targets {
		msg := m
		msg.Endpoint, msg.P256dh, msg.Auth = t.Endpoint, t.P256dh, t.Auth
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		st, err := webpush.Send(ctx, pushHTTP, key, pushSubject, msg)
		cancel()
		if t.Auth == "" && err != nil {
			err = errors.New("подписка не расшифрована (данные перенесены на другой компьютер) — подключите телефон заново")
		}
		r := pushResult{Name: t.Name, OK: err == nil}
		if err != nil {
			r.Err = trimRunes(err.Error(), 200)
		}
		res = append(res, r)
		if st == 404 || st == 410 {
			a.pushRemove(t.ID, "служба уведомлений сообщила, что подписка телефона «"+t.Name+"» больше не действует (удалено приложение, сброшены данные Chrome или отозвано разрешение)")
			continue
		}
		a.mu.Lock()
		for i := range a.data.Settings.Push.Devices {
			if d := &a.data.Settings.Push.Devices[i]; d.ID == t.ID {
				if err == nil {
					d.LastOK, d.LastErr = time.Now(), ""
				} else {
					d.LastErr = r.Err
					if st == 403 {
						d.LastErr = "ключ уведомлений не совпадает с подпиской — подключите телефон заново (" + r.Err + ")"
					}
				}
			}
		}
		a.mu.Unlock()
	}
	a.requestSave()
	return res
}

func (a *App) pushRemove(id, why string) {
	a.mu.Lock()
	st := &a.data.Settings.Push
	for i, d := range st.Devices {
		if d.ID == id {
			st.Devices = append(st.Devices[:i:i], st.Devices[i+1:]...)
			a.logLocked("info", "", "📱 Телефон отключён от пуш-уведомлений: "+d.Name, why)
			break
		}
	}
	a.mu.Unlock()
	a.requestSave()
}

func (a *App) pushTest(onlyID string) []pushResult {
	a.mu.Lock()
	key, err := a.pushKeyLocked()
	targets := a.pushTargetsLocked(onlyID)
	a.mu.Unlock()
	if err != nil {
		return []pushResult{{Name: "—", Err: err.Error()}}
	}
	if len(targets) == 0 {
		return []pushResult{{Name: "—", Err: "нет подключённых телефонов"}}
	}
	var res []pushResult
	for _, t := range targets {
		b, _ := json.Marshal(map[string]interface{}{"title": "🔔 Zentrix CSL: проверка", "body": "Пуш-уведомления работают. Устройство: " + t.Name,
			"tag": "test", "id": "", "sev": "warning", "url": "/m/"})
		res = append(res, a.pushDeliver(key, []pushTarget{t}, webpush.Message{Payload: b, Urgency: "high", TTL: time.Hour})...)
	}
	return res
}

// ---------------------------------------------------------------- API панели

func (a *App) pushInfo() map[string]interface{} {
	a.mu.RLock()
	defer a.mu.RUnlock()
	p := a.data.Settings.Push
	port := p.Port
	if port <= 0 {
		port = pushDefaultPort
	}
	type dev struct {
		ID       string    `json:"id"`
		Name     string    `json:"name"`
		Created  time.Time `json:"created"`
		LastOK   time.Time `json:"lastOk"`
		LastErr  string    `json:"lastErr,omitempty"`
		LastSeen time.Time `json:"lastSeen"`
	}
	devs := []dev{}
	for _, d := range p.Devices {
		devs = append(devs, dev{d.ID, d.Name, d.Created, d.LastOK, d.LastErr, d.LastSeen})
	}
	var urls []string
	for _, ip := range a.push.ips {
		h := ip
		if strings.Contains(ip, ":") {
			h = "[" + ip + "]"
		}
		urls = append(urls, "https://"+h+":"+strconv.Itoa(port)+"/m/")
	}
	on := []string{}
	for _, c := range pushCats() {
		if pushCatsOn(p)[c.ID] {
			on = append(on, c.ID)
		}
	}
	return map[string]interface{}{
		"enabled": p.Enabled, "port": port, "names": p.Names, "warning": p.Warning, "recovered": p.Recovered, "on": on,
		"cats": pushCats(), "devices": devs, "running": a.push.srv != nil, "err": a.push.err, "urls": urls,
		"caFp": pushCAFingerprint(p.CACert), "approve": p.Approve,
	}
}

func (a *App) apiPush(w http.ResponseWriter, r *http.Request, p string) {
	switch {
	case p == "push" && r.Method == "GET":
		writeJSON(w, a.pushInfo())
	case p == "push" && r.Method == "POST":
		var q struct {
			Enabled   bool     `json:"enabled"`
			Port      int      `json:"port"`
			Names     string   `json:"names"`
			Warning   bool     `json:"warning"`
			Recovered bool     `json:"recovered"`
			Cats      []string `json:"cats"`
		}
		if err := readJSON(r, &q); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if q.Port == 0 {
			q.Port = pushDefaultPort
		}
		if _, err := pushParseNames(q.Names); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		a.mu.Lock()
		s := a.data.Settings
		if q.Port < 1024 || q.Port > 65535 || q.Port == s.GUIPort || q.Port == s.AgentPort {
			a.mu.Unlock()
			writeErr(w, 400, "порт телефона: 1024–65535, не совпадает с портами панели и агентов")
			return
		}
		known := map[string]bool{}
		for _, c := range pushCats() {
			known[c.ID] = true
		}
		cats := []string{}
		for _, o := range q.Cats {
			if known[o] {
				cats = append(cats, o)
			}
		}
		st := &a.data.Settings.Push
		restart := st.Enabled != q.Enabled || st.Port != q.Port || st.Names != q.Names || a.push.srv == nil && q.Enabled
		st.Enabled, st.Port, st.Names, st.Warning, st.Recovered = q.Enabled, q.Port, strings.TrimSpace(q.Names), q.Warning, q.Recovered
		st.Cats, st.CatsSet = cats, true
		a.mu.Unlock()
		a.requestSave()
		if restart {
			a.restartPushServer()
		}
		writeJSON(w, a.pushInfo())
	case p == "push/pair" && r.Method == "POST":
		a.mu.Lock()
		if a.push.srv == nil {
			a.mu.Unlock()
			writeErr(w, 400, "порт телефона не запущен — включите пуш и сохраните")
			return
		}
		a.push.pairCode, a.push.pairUntil, a.push.pairBad = randToken(16), time.Now().Add(pushPairTTL), 0
		code, until := a.push.pairCode, a.push.pairUntil
		a.mu.Unlock()
		info := a.pushInfo()
		var urls []string
		for _, u := range info["urls"].([]string) {
			urls = append(urls, u+"?pair="+code)
		}
		writeJSON(w, map[string]interface{}{"urls": urls, "code": code, "until": until, "caFp": info["caFp"]})
	case strings.HasPrefix(p, "push/phone/"):
		// API телефона через рабочее место (push_relay.go)
		a.pushPhoneAPI(w, r, strings.TrimPrefix(p, "push/phone/"))
	case p == "push/leaf" && r.Method == "POST":
		a.apiPushLeaf(w, r)
	case p == "push/approve" && r.Method == "POST":
		a.apiPushApprove(w, r) // подтверждение опасных действий на телефоне (phoneapprove.go)
	case p == "push/test" && r.Method == "POST":
		var q struct {
			ID string `json:"id"`
		}
		readJSON(r, &q)
		writeJSON(w, map[string]interface{}{"results": a.pushTest(q.ID)})
	case p == "push/remove" && r.Method == "POST":
		var q struct {
			ID string `json:"id"`
		}
		if err := readJSON(r, &q); err != nil || q.ID == "" {
			writeErr(w, 400, "не указано устройство")
			return
		}
		a.pushRemove(q.ID, "отключено в панели")
		writeJSON(w, a.pushInfo())
	case p == "push/ca.crt" && r.Method == "GET":
		a.pushServeCA(w)
	case p == "push/firewall" && r.Method == "POST":
		a.mu.RLock()
		port := a.data.Settings.Push.Port
		a.mu.RUnlock()
		if port <= 0 {
			port = pushDefaultPort
		}
		if err := winapi.ShellExecute("runas", "cmd.exe", pushFirewallArgs(port), "", 0); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 404, "нет такого метода")
	}
}

// pushFirewallArgs — правило брандмауэра для порта телефона: только из
// локальных сетей и VPN (порт не должен быть доступен из интернета, даже
// если на шлюзе по ошибке сделают проброс).
func pushFirewallArgs(port int) string {
	var v4 []string
	for _, n := range pushPrivateNets {
		if !strings.Contains(n, ":") {
			v4 = append(v4, n)
		}
	}
	return "/c " + strings.Join([]string{
		`netsh advfirewall firewall delete rule name="Zentrix CSL Phone"`,
		fmt.Sprintf(`netsh advfirewall firewall add rule name="Zentrix CSL Phone" dir=in action=allow protocol=TCP localport=%d remoteip=%s profile=any`, port, strings.Join(v4, ",")),
	}, " & ")
}
