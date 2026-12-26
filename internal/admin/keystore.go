package admin

// Шифрование секретов в файле данных (1.0.274). До этой версии под DPAPI
// хранились только пароли узлов, секреты клиентов, пароль копий данных,
// ключ рабочего места и пароль Ideco; токен Telegram, пароль почты,
// постоянный пароль RustDesk, учётная запись автоустановки, пароли и ключи
// API консоли Vinchin, секрет Google Authenticator, ключи агентов, ключ
// панели и закрытый ключ TLS лежали открытым текстом: программа-шпион,
// которая просто копирует файлы и уходит, забирала их одним файлом.
//
// Теперь они тоже под DPAPI (ключ текущей учётной записи Windows). Это не
// защита от вируса, который работает на этом компьютере под той же учётной
// записью (он может попросить Windows расшифровать), — от такого защищает
// подтверждение опасных действий на телефоне (phoneapprove.go). Но украденный
// файл без этого компьютера бесполезен.
//
// Старые файлы читаются как раньше (открытый текст) и шифруются при первом
// сохранении. В памяти программы секреты открыты; поле *Enc в памяти не
// пустое только если расшифровать не удалось — тогда оно сохраняется как
// было (секрет не теряется, например, при временной ошибке DPAPI), а ключи
// агентов не перевыпускаются.

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

type secretField struct {
	name       string
	plain, enc *string
}

// settingsSecrets — секреты настроек, которые с 1.0.274 хранятся под DPAPI.
func settingsSecrets(s *Settings) []secretField {
	return []secretField{
		{"токен Telegram", &s.TelegramToken, &s.TelegramTokenEnc},
		{"пароль почты", &s.MailPass, &s.MailPassEnc},
		{"пароль RustDesk", &s.RustDeskPassword, &s.RustDeskPasswordEnc},
		{"пароль автоустановки агентов", &s.AutoInstallPass, &s.AutoInstallPassEnc},
		{"секрет Google Authenticator", &s.TotpSecret, &s.TotpSecretEnc},
		{"ключ резервного сервера", &s.FailoverKey, &s.FailoverKeyEnc},
		{"секрет вебхука", &s.WebhookSecret, &s.WebhookSecretEnc},
		{"общий ключ агентов", &s.AgentKey, &s.AgentKeyEnc},
		{"ключ панели", &s.GUIToken, &s.GUITokenEnc},
	}
}

// clientSecrets — секреты клиента (кроме Secrets и паролей узлов, которые
// шифровались и раньше).
func clientSecrets(c *Client) []secretField {
	out := []secretField{{"ключ агентов клиента «" + c.Name + "»", &c.AgentKey, &c.AgentKeyEnc}}
	for i := range c.Backups {
		b := &c.Backups[i]
		out = append(out,
			secretField{"пароль консоли «" + b.Name + "»", &b.Pass, &b.PassEnc},
			secretField{"ключ API консоли «" + b.Name + "»", &b.APIKey, &b.APIKeyEnc})
	}
	return out
}

// openSecret — при загрузке: открытый текст (старый файл) остаётся, иначе
// расшифровка. false — зашифрованное значение есть, но не расшифровалось.
func openSecret(f secretField) bool {
	if *f.plain != "" {
		*f.enc = ""
		return true
	}
	if *f.enc == "" {
		return true
	}
	if p := unprotect(*f.enc); p != "" {
		*f.plain, *f.enc = p, ""
		return true
	}
	return false
}

// sealSecret — при сохранении копии: значение в *enc, открытое поле пустое.
// Нерасшифрованное при загрузке значение (*enc в памяти) сохраняется как
// было; если DPAPI недоступен — секрет остаётся открытым, а не теряется.
func sealSecret(f secretField) {
	if *f.plain == "" {
		return // *enc — как в памяти (пусто или нерасшифрованное)
	}
	if e := protect(*f.plain); e != "" {
		*f.enc, *f.plain = e, ""
		return
	}
	*f.enc = ""
}

// openDataSecrets расшифровывает новые секреты файла данных; возвращает
// названия нерасшифрованных.
func openDataSecrets(d *dataFile) []string {
	var fails []string
	for _, f := range settingsSecrets(&d.Settings) {
		if !openSecret(f) {
			fails = append(fails, f.name)
		}
	}
	s := &d.Settings
	if s.IdecoPass == "" && s.IdecoPassEnc != "" {
		// до 1.0.274 пароль Ideco при запуске не расшифровывался и
		// пропадал при следующем сохранении
		s.IdecoPass = unprotect(s.IdecoPassEnc)
	}
	for _, c := range d.Clients {
		for _, f := range clientSecrets(c) {
			if !openSecret(f) {
				fails = append(fails, f.name)
			}
		}
	}
	return fails
}

// sealDataSecrets шифрует новые секреты в КОПИИ данных для записи на диск.
// Срез Backups копируется — у клиента в памяти он общий с копией.
func sealDataSecrets(s *Settings, cc *Client) {
	if s != nil {
		for _, f := range settingsSecrets(s) {
			sealSecret(f)
		}
	}
	if cc != nil {
		cc.Backups = append([]BackupRule(nil), cc.Backups...)
		for _, f := range clientSecrets(cc) {
			sealSecret(f)
		}
	}
}

// scrubBackupEnc — импорт клиента: расшифровать, что получится, остальное
// (зашифровано чужим компьютером) выбросить. Срез Backups должен быть своим.
func scrubBackupEnc(c *Client) {
	for i := range c.Backups {
		b := &c.Backups[i]
		openSecret(secretField{"", &b.Pass, &b.PassEnc})
		openSecret(secretField{"", &b.APIKey, &b.APIKeyEnc})
		b.PassEnc, b.APIKeyEnc = "", ""
	}
}

// keepSecretEnc — сохранение настроек из панели: поля *Enc панели не
// показываются и из запроса не берутся.
func keepSecretEnc(s *Settings, old Settings) {
	cur, prev := settingsSecrets(s), settingsSecrets(&old)
	for i := range cur {
		*cur[i].enc = *prev[i].enc
	}
}

// hideSecretEnc — для ответа панели.
func hideSecretEnc(s *Settings) {
	for _, f := range settingsSecrets(s) {
		*f.enc = ""
	}
}

// ---------------------------------------------------------------- ключ TLS

const agentKeyFile, agentKeyFileEnc = "agent-key.pem", "agent-key.pem.dpapi"

// readAgentKeyPEM — закрытый ключ TLS порта агентов: открытый файл (старая
// версия, перенос, восстановление) имеет приоритет и сразу шифруется.
func readAgentKeyPEM(dir string) ([]byte, error) {
	plainPath, encPath := filepath.Join(dir, agentKeyFile), filepath.Join(dir, agentKeyFileEnc)
	if b, err := os.ReadFile(plainPath); err == nil && len(b) > 0 {
		if writeAgentKeyPEM(dir, b) == nil {
			if _, err := os.Stat(encPath); err == nil {
				os.Remove(plainPath)
			}
		}
		return b, nil
	}
	enc, err := os.ReadFile(encPath)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(enc)))
	if err != nil {
		return nil, err
	}
	b, err := winapi.Unprotect(raw)
	if err != nil || len(b) == 0 {
		return nil, errors.New("ключ TLS не расшифрован (файл перенесён с другого компьютера или учётной записи)")
	}
	return b, nil
}

// writeAgentKeyPEM — ключ под DPAPI (agent-key.pem.dpapi); если DPAPI
// недоступен — открытым файлом, как раньше.
func writeAgentKeyPEM(dir string, keyPEM []byte) error {
	plainPath, encPath := filepath.Join(dir, agentKeyFile), filepath.Join(dir, agentKeyFileEnc)
	if enc, err := winapi.Protect(keyPEM); err == nil && len(enc) > 0 {
		if err := writeFileAtomic(encPath, []byte(base64.StdEncoding.EncodeToString(enc))); err == nil {
			os.Remove(plainPath)
			return nil
		}
	}
	return os.WriteFile(plainPath, keyPEM, 0600)
}

// loadAgentKeyPair — сертификат и ключ TLS порта агентов.
func loadAgentKeyPair(dir string) (tls.Certificate, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, "agent-cert.pem"))
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := readAgentKeyPEM(dir)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}
