package admin

// Точка подключения телефонов на рабочем месте (1.0.268, просьба владельца:
// «при подключении на рабочем месте всё равно требует Wi-Fi, а рабочее место
// в другом офисе»).
//
// Раньше телефон подключался только к порту 8767 самого сервера — из
// другого офиса до него не достать без VPN. Теперь рабочее место может само
// открыть порт телефона в своей сети:
//   - страница телефона та же (web/m), а запросы телефона /m/api/* рабочее
//     место передаёт на сервер (/api/push/phone/*) по уже защищённому каналу
//     рабочего места (TLS, закреплённый отпечаток сервера, ключ доступа);
//   - сертификат порта подписывает CA сервера (/api/push/leaf): закрытый
//     ключ CA сервер не отдаёт — рабочее место присылает только свой
//     открытый ключ. На телефоне — тот же единственный сертификат панели;
//   - пуши по-прежнему отправляет сервер (через Google FCM), рабочее место
//     может быть выключено — уведомления придут; оно нужно лишь для
//     подключения и чтобы открыть тревогу по нажатию в своём офисе.
// Настройки точки — свои у рабочего места (его Settings.Push: Enabled, Port,
// Names), меняются на /api/local/push. Подписать сертификат может только
// рабочее место с полными правами (remoteForbidden: POST для «просмотра»).

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// ---------------------------------------------------------------- сервер

// apiPushLeaf: подписать сертификат точки подключения рабочего места.
func (a *App) apiPushLeaf(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Pub string   `json:"pub"` // PKIX DER, base64
		IPs []string `json:"ips"`
	}
	if err := readJSON(r, &q); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	der, err := base64.StdEncoding.DecodeString(q.Pub)
	if err != nil {
		writeErr(w, 400, "неверный открытый ключ")
		return
	}
	pk, err := x509.ParsePKIXPublicKey(der)
	pub, ok := pk.(*ecdsa.PublicKey)
	if err != nil || !ok || pub.Curve != elliptic.P256() {
		writeErr(w, 400, "нужен открытый ключ ECDSA P-256")
		return
	}
	ips, err := pushParseNames(strings.Join(q.IPs, ","))
	if err != nil || len(ips) == 0 || len(ips) > 32 {
		writeErr(w, 400, fmt.Sprintf("адреса точки подключения: %v", err))
		return
	}
	a.mu.Lock()
	if !a.data.Settings.Push.Enabled {
		a.mu.Unlock()
		writeErr(w, 400, "пуш-уведомления выключены на сервере — включите: Настройки → «📱 Пуш на телефон»")
		return
	}
	ca, caKey, err := a.pushCALocked()
	if err != nil {
		a.mu.Unlock()
		writeErr(w, 500, err.Error())
		return
	}
	ws, _ := url.QueryUnescape(r.Header.Get("X-NM-User"))
	if ws == "" {
		ws = "этот компьютер"
	}
	a.logLocked("info", "", "📱 Точка подключения телефонов: рабочее место «"+ws+"»",
		"Сертификат порта телефона выдан для адресов: "+strings.Join(ips, ", "))
	a.mu.Unlock()
	leaf, err := pushSignLeaf(ca, caKey, pub, ips)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"chain": []string{base64.StdEncoding.EncodeToString(leaf), base64.StdEncoding.EncodeToString(ca.Raw)}})
}

// ---------------------------------------------------------------- рабочее место

// pushRelayCert: новый ключ (только в памяти) + сертификат от сервера.
func (a *App) pushRelayCert(ctx context.Context, ips []string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	var out struct {
		Chain []string `json:"chain"`
	}
	if err := a.conn().do(ctx, "POST", "push/leaf", map[string]interface{}{"pub": base64.StdEncoding.EncodeToString(pubDER), "ips": ips}, &out); err != nil {
		return tls.Certificate{}, err
	}
	if len(out.Chain) != 2 {
		return tls.Certificate{}, errors.New("сервер не выдал сертификат")
	}
	var chain [][]byte
	for _, c := range out.Chain {
		b, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			return tls.Certificate{}, errors.New("неверный сертификат от сервера")
		}
		chain = append(chain, b)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	if lp, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !lp.Equal(&key.PublicKey) {
		return tls.Certificate{}, errors.New("сертификат от сервера выписан не на ключ этого компьютера")
	}
	return tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, nil
}

// restartPushRelay (пере)запускает точку подключения на рабочем месте. Если
// сервер недоступен — повторяет раз в минуту. Без a.mu.
func (a *App) restartPushRelay() {
	a.mu.Lock()
	old := a.push.srv
	a.push.srv, a.push.err, a.push.ips = nil, "", nil
	a.push.relayGen++
	gen := a.push.relayGen
	p := a.data.Settings.Push
	a.mu.Unlock()
	if old != nil {
		old.Close()
	}
	if !p.Enabled || !a.clientMode() {
		return
	}
	go func() {
		for {
			err := a.startPushRelay(p, gen)
			a.mu.Lock()
			current := a.push.relayGen == gen
			if err != nil && current {
				a.push.err = err.Error()
			}
			a.mu.Unlock()
			if err == nil || !current {
				return
			}
			log.Printf("точка подключения телефонов: %v", err)
			select {
			case <-a.quit:
				return
			case <-time.After(time.Minute):
			}
		}
	}()
}

func (a *App) startPushRelay(p PushSettings, gen int) error {
	extra, _ := pushParseNames(p.Names)
	ips := uniqStrings(append(pushLocalIPs(), extra...))
	if len(ips) == 0 {
		return errors.New("у компьютера нет адреса локальной сети — укажите его в «Дополнительные адреса»")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	cert, err := a.pushRelayCert(ctx, ips)
	cancel()
	if err != nil {
		return errors.New("сертификат от сервера: " + err.Error())
	}
	port := p.Port
	if port <= 0 {
		port = pushDefaultPort
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
	if err != nil {
		return fmt.Errorf("порт %d: %v", port, err)
	}
	ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	srv := &http.Server{Handler: pushPhoneHandler(a.pushRelayAPI, a.pushRelayCA), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	a.mu.Lock()
	if a.push.relayGen != gen {
		a.mu.Unlock()
		ln.Close()
		return nil
	}
	a.push.srv, a.push.ips, a.push.err = srv, ips, ""
	a.mu.Unlock()
	log.Printf("Точка подключения телефонов: порт %d, адреса: %s", port, strings.Join(ips, ", "))
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("push relay: %v", err)
		}
	}()
	return nil
}

var pushRelaySub = regexp.MustCompile(`^[a-z]{1,20}$`)

// pushRelayAPI передаёт запрос телефона на сервер.
func (a *App) pushRelayAPI(w http.ResponseWriter, r *http.Request, sub string) {
	if !pushRelaySub.MatchString(sub) || r.Method != "GET" && r.Method != "POST" {
		writeErr(w, 404, "нет такого метода")
		return
	}
	var body io.Reader
	if r.Method == "POST" {
		b, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		body = bytes.NewReader(b)
	}
	path := "push/phone/" + sub
	if r.URL.Query().Get("all") == "1" {
		path += "?all=1" // «Показать все тревоги» на телефоне
	}
	resp, err := a.pushRelayDo(r.Context(), r.Method, path, body, r)
	if err != nil {
		writeErr(w, 502, "нет связи с сервером Zentrix CSL: "+netErrText(err))
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if (resp.StatusCode == 401 || resp.StatusCode == 403) && resp.Header.Get("X-Zentrix-Phone") != "1" {
		// отказал не API телефона, а сервер рабочему месту (ключ удалён,
		// права «просмотр») — телефон не должен считать себя отключённым
		writeErr(w, 502, "сервер Zentrix CSL не принял рабочее место-посредник: "+errText(b))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(resp.StatusCode)
	w.Write(b)
}

func (a *App) pushRelayCA(w http.ResponseWriter) {
	resp, err := a.pushRelayDo(context.Background(), "GET", "push/ca.crt", nil, nil)
	if err != nil {
		writeErr(w, 502, "нет связи с сервером Zentrix CSL: "+netErrText(err))
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		writeErr(w, resp.StatusCode, errText(b))
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="zentrix-csl-phone-ca.crt"`)
	w.Write(b)
}

func (a *App) pushRelayDo(ctx context.Context, method, path string, body io.Reader, from *http.Request) (*http.Response, error) {
	rc := a.conn()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	req, err := http.NewRequestWithContext(ctx, method, rc.info.base.String()+"/api/"+path, body)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+rc.info.token)
	req.Header.Set("X-ZentrixCSL", "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if from != nil {
		if t := from.Header.Get("X-Push-Token"); t != "" && len(t) < 200 {
			req.Header.Set("X-Push-Token", t)
		}
		if ip, _, err := net.SplitHostPort(from.RemoteAddr); err == nil {
			req.Header.Set("X-Push-Phone-IP", ip)
		}
	}
	resp, err := rc.client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	resp.Body = &cancelBody{resp.Body, cancel}
	return resp, nil
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelBody) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func errText(b []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(b, &e) == nil && e.Error != "" {
		return e.Error
	}
	return trimRunes(strings.TrimSpace(string(b)), 200)
}

func pushURLs(ips []string, port int) []string {
	var out []string
	for _, ip := range ips {
		out = append(out, "https://"+net.JoinHostPort(ip, strconv.Itoa(port))+"/m/")
	}
	return out
}

// apiLocalPush — /api/local/push*: точка подключения ЭТОГО рабочего места.
func (a *App) apiLocalPush(w http.ResponseWriter, r *http.Request, sub string) {
	if !a.clientMode() {
		writeErr(w, 400, "точка подключения нужна только рабочему месту — на сервере телефоны подключаются к его порту телефона")
		return
	}
	info := func() map[string]interface{} {
		a.mu.RLock()
		defer a.mu.RUnlock()
		p := a.data.Settings.Push
		port := p.Port
		if port <= 0 {
			port = pushDefaultPort
		}
		urls := pushURLs(a.push.ips, port)
		if urls == nil {
			urls = []string{}
		}
		return map[string]interface{}{"enabled": p.Enabled, "port": port, "names": p.Names, "running": a.push.srv != nil, "err": a.push.err, "urls": urls}
	}
	switch {
	case sub == "" && r.Method == "GET":
		writeJSON(w, info())
	case sub == "" && r.Method == "POST":
		var q struct {
			Enabled bool   `json:"enabled"`
			Port    int    `json:"port"`
			Names   string `json:"names"`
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
		if q.Port < 1024 || q.Port > 65535 || q.Port == a.data.Settings.GUIPort {
			a.mu.Unlock()
			writeErr(w, 400, "порт телефона: 1024–65535, не совпадает с портом панели")
			return
		}
		st := &a.data.Settings.Push
		st.Enabled, st.Port, st.Names = q.Enabled, q.Port, strings.TrimSpace(q.Names)
		a.logLocked("info", "", map[bool]string{true: "📱 Точка подключения телефонов включена", false: "📱 Точка подключения телефонов выключена"}[q.Enabled], "")
		a.mu.Unlock()
		a.requestSave()
		a.restartPushRelay()
		if q.Enabled {
			// первая попытка обычно занимает доли секунды — сразу показать итог
			for i := 0; i < 30; i++ {
				time.Sleep(200 * time.Millisecond)
				a.mu.RLock()
				done := a.push.srv != nil || a.push.err != ""
				a.mu.RUnlock()
				if done {
					break
				}
			}
		}
		writeJSON(w, info())
	case sub == "firewall" && r.Method == "POST":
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
		writeErr(w, 404, "not found")
	}
}
