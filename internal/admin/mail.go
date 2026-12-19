package admin

// Почта (1.0.48): Zentrix CSL умеет отправлять отчёты по SMTP — сначала
// «Инвентаризация» (inventory_report.go), кнопка на печатном отчёте и
// «Отправить по почте» в «Инвентаризации». Настройки — Настройки →
// «Почта (SMTP)»: MailHost, MailPort (465 — TLS сразу, 587 — STARTTLS,
// 25 — без шифрования), MailUser/MailPass (пароль приложения, если включена
// двухфакторная защита), MailFrom, MailTo (получатели по умолчанию).
// Пароль хранится в том же файле данных, что токен Telegram. Только
// стандартная библиотека: net/smtp, crypto/tls, mime.

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"time"
)

// mailAcc is one mailbox: the address and, for the SMTP server, an optional
// account name that differs from the address.
type mailAcc struct {
	addr string
}

// mailCfg is a copy of the mail settings read under the lock (the sending
// itself runs without the lock — the network can be slow).
type mailCfg struct {
	Host, User, Pass, From string
	Port                   int
	To                     []string
}

func (a *App) mailCfgLocked() mailCfg {
	s := a.data.Settings
	c := mailCfg{Host: strings.TrimSpace(s.MailHost), User: strings.TrimSpace(s.MailUser),
		Pass: s.MailPass, Port: s.MailPort, From: strings.TrimSpace(s.MailFrom)}
	if c.Port == 0 {
		c.Port = 587
	}
	if c.From == "" && strings.Contains(c.User, "@") {
		c.From = c.User
	}
	c.To = splitMailTo(s.MailTo)
	return c
}

// splitMailTo: the recipients — comma, semicolon or whitespace separated.
func splitMailTo(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r' }) {
		p = strings.TrimSpace(p)
		if p != "" && !seen[strings.ToLower(p)] {
			seen[strings.ToLower(p)] = true
			out = append(out, p)
		}
	}
	return out
}

// mailMessage builds the letter: an HTML body plus attachments. The text is
// quoted-printable-free: UTF-8 with base64 for the subject (RFC 2047) and
// the attachments (RFC 2045); the HTML body goes as a base64 part so no
// line-length limits of SMTP break it.
func mailMessage(from string, to []string, subject, html string, files map[string][]byte) []byte {
	var b strings.Builder
	host := ""
	if i := strings.LastIndexByte(from, '@'); i >= 0 {
		host = from[i+1:]
	}
	if host == "" {
		host = "netmonitor.local"
	}
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + strings.Join(to, ", ") + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("X-Mailer: Zentrix CSL\r\n")
	b.WriteString("Content-Type: multipart/mixed; boundary=\"nm-" + host + "\"\r\n\r\n")

	// the HTML body
	b.WriteString("--nm-" + host + "\r\nContent-Type: text/html; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	body := base64.StdEncoding.EncodeToString([]byte(html))
	for len(body) > 76 {
		b.WriteString(body[:76] + "\r\n")
		body = body[76:]
	}
	b.WriteString(body + "\r\n")

	// the attachments
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sortStrings(names)
	for _, name := range names {
		b.WriteString("--nm-" + host + "\r\nContent-Type: application/octet-stream; name=\"" + mime.QEncoding.Encode("utf-8", name) + "\"\r\n")
		b.WriteString("Content-Transfer-Encoding: base64\r\n")
		b.WriteString("Content-Disposition: attachment; filename=\"" + mime.QEncoding.Encode("utf-8", name) + "\"\r\n\r\n")
		data := base64.StdEncoding.EncodeToString(files[name])
		for len(data) > 76 {
			b.WriteString(data[:76] + "\r\n")
			data = data[76:]
		}
		b.WriteString(data + "\r\n")
	}
	b.WriteString("--nm-" + host + "--\r\n")
	return []byte(b.String())
}

// sortStrings sorts the attachment names (small n, insertion sort keeps it
// free of the extra import and keeps the letter deterministic).
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// sendMail delivers one letter. to must be non-empty; the settings come from
// a.data.Settings (call without holding the lock — the network may take up
// to a minute).
func (a *App) sendMail(to []string, subject, html string, files map[string][]byte) error {
	if len(to) == 0 {
		return errors.New("не указан адрес получателя")
	}
	a.mu.RLock()
	c := a.mailCfgLocked()
	a.mu.RUnlock()
	if c.Host == "" {
		return errors.New("SMTP-сервер не задан: Настройки → «Почта (SMTP)»")
	}
	if c.From == "" {
		return errors.New("не задан адрес отправителя: Настройки → «Почта (SMTP)» → «От»")
	}
	addr := net.JoinHostPort(c.Host, fmt.Sprint(c.Port))
	d := &net.Dialer{Timeout: 20 * time.Second}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf("нет соединения с %s: %s", addr, shortNetErr(err))
	}
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	host, _, _ := net.SplitHostPort(addr)
	tlsc := &tls.Config{ServerName: host}
	if c.Port == 465 {
		t := tls.Client(conn, tlsc)
		if err := t.Handshake(); err != nil {
			conn.Close()
			return fmt.Errorf("TLS: %s", err)
		}
		conn = t
	}
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("SMTP: %s", err)
	}
	defer cl.Close()
	if c.Port != 465 { // STARTTLS when the server supports it
		if ok, _ := cl.Extension("STARTTLS"); ok {
			if err := cl.StartTLS(tlsc); err != nil {
				return fmt.Errorf("STARTTLS: %s", err)
			}
		}
	}
	if c.User != "" { // PlainAuth sends the password only over TLS
		auth := smtp.PlainAuth("", c.User, c.Pass, host)
		if err := cl.Auth(auth); err != nil {
			return fmt.Errorf("вход не принят: %s", err)
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return fmt.Errorf("MAIL FROM: %s", err)
	}
	for _, rcpt := range to {
		if err := cl.Rcpt(rcpt); err != nil {
			return fmt.Errorf("получатель %s: %s", rcpt, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return fmt.Errorf("DATA: %s", err)
	}
	if _, err := w.Write(mailMessage(c.From, to, subject, html, files)); err != nil {
		return fmt.Errorf("письмо: %s", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("письмо: %s", err)
	}
	return cl.Quit()
}

// apiMailTest: Настройки → «Почта (SMTP)» → «Отправить тестовое письмо».
// The recipient is the query parameter or the default list.
func (a *App) apiMailTest(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-NM-Role") == "view" { // a workstation with the «view» role cannot send anything
		writeErr(w, 403, "нет прав: рабочее место только для просмотра")
		return
	}
	a.mu.RLock()
	to := splitMailTo(r.URL.Query().Get("to"))
	if len(to) == 0 {
		to = a.mailCfgLocked().To
	}
	a.mu.RUnlock()
	if len(to) == 0 {
		writeErr(w, 400, "не заданы получатели: укажите адрес или Настройки → «Почта (SMTP)» → «Получатели по умолчанию»")
		return
	}
	html := `<!doctype html><meta charset="utf-8"><body style="font:14px/1.5 'Segoe UI',Arial,sans-serif"><p>Это проверочное письмо Zentrix CSL — почта настроена правильно.</p><p style="color:#6b7a8c;font-size:12px">Дальше сюда можно отправлять отчёты «Инвентаризация» (кнопка «Отправить по почте» на печатном отчёте).</p></body>`
	if err := a.sendMail(to, "Zentrix CSL: проверка почты", html, nil); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.logLocked("info", "", "Почта: проверка отправлена", "письмо ушло на "+strings.Join(to, ", "))
	writeJSON(w, map[string]bool{"ok": true})
}
