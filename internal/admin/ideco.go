package admin

// Интеграция с Ideco UTM / Ideco NGFW Novum (1.0.263, запрос владельца:
// «настроить айдеко с панели, добавить поля лог/пас»). Используются только
// операции из официальной документации Ideco (docs.ideco.ru → Спецификация
// REST API):
//   - POST /web/auth/login {login, password, rest_path} — вход, сессия
//     в cookie (у администратора не должно быть 2FA — иначе 401);
//   - GET  /web/whoami — учётная запись и права;
//   - GET  /openapi.yaml — спецификация REST API этой версии.
// Сертификат Ideco самоподписанный — TLS принимается без проверки
// (как у агентов программы); порт по умолчанию 8443.
// Создание правил (контент-фильтр и т.п.) через API — следующий шаг:
// пути и тела запросов зависят от версии, их панель находит в
// спецификации этой установки и показывает в окне проверки.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"sort"
	"strings"
	"time"
)

// idecoResult — ответ проверки связи (POST /api/ideco/check).
type idecoResult struct {
	OK       bool     `json:"ok"`
	Err      string   `json:"err,omitempty"`
	User     string   `json:"user,omitempty"`
	Rights   []string `json:"rights,omitempty"`
	Sections []string `json:"sections,omitempty"` // разделы API в спецификации этой версии
	Note     string   `json:"note,omitempty"`
}

func idecoClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:     jar,
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // самоподписанный сертификат Ideco
		},
	}
}

func (a *App) idecoBase() (string, string, string) {
	s := a.data.Settings
	u := strings.TrimSpace(s.IdecoURL)
	if u != "" && !strings.Contains(u, "://") {
		u = "https://" + u
	}
	u = strings.TrimRight(u, "/")
	return u, strings.TrimSpace(s.IdecoUser), s.IdecoPass
}

// apiIdecoCheck: POST /api/ideco/check — вход, права и разделы API.
func (a *App) apiIdecoCheck(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	base, user, pass := a.idecoBase()
	a.mu.RUnlock()
	if base == "" || user == "" {
		writeErr(w, 400, "заполните адрес Ideco и логин в настройках и сохраните")
		return
	}
	res := a.idecoCheck(base, user, pass)
	if !res.OK {
		writeJSON(w, res) // ошибки соединения — не 500, окно показывает причину
		return
	}
	writeJSON(w, res)
}

func (a *App) idecoCheck(base, user, pass string) idecoResult {
	cl := idecoClient()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// вход (документация Ideco: POST /web/auth/login, сессия в cookie)
	body, _ := json.Marshal(map[string]string{"login": user, "password": pass, "rest_path": "/"})
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/web/auth/login", bytes.NewReader(body))
	if err != nil {
		return idecoResult{Err: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return idecoResult{Err: "нет связи с Ideco: " + err.Error()}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 {
			return idecoResult{Err: "вход не принят (401): неверный логин/пароль, или у администратора включена двухфакторная аутентификация — для API нужна учётная запись без 2FA"}
		}
		return idecoResult{Err: fmt.Sprintf("вход не удался: код %d", resp.StatusCode)}
	}

	// учётная запись и права
	res := idecoResult{OK: true}
	who, err := idecoGet(cl, base, "/web/whoami")
	if err != nil {
		res.Note = "Вход выполнен, но /web/whoami недоступен (" + err.Error() + ") — версия Ideco без этого метода; права показать нельзя."
	} else {
		var m struct {
			Login    string   `json:"login"`
			Username string   `json:"username"`
			Rights   []string `json:"rights"`
			ACL      any      `json:"acl"`
		}
		if json.Unmarshal(who, &m) == nil {
			res.User = m.Login
			if res.User == "" {
				res.User = m.Username
			}
			res.Rights = m.Rights
		}
	}

	// разделы API этой версии: пути из спецификации (без параметров), по
	// ним видно, какие операции автоматизации поддерживает установка
	if spec, err := idecoGet(cl, base, "/openapi.yaml"); err == nil {
		res.Sections = idecoSpecPaths(spec)
		note := "Спецификация API прочитана. Разделы ниже — какие операции автоматизации есть в этой версии Ideco; создание разрешающих правил контент-фильтра подключим по путям этой спецификации."
		res.Note = res.Note + note
	}
	return res
}

func idecoGet(cl *http.Client, base, path string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", base+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: код %d", path, resp.StatusCode)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return buf.Bytes(), nil
}

// idecoSpecPaths — пути вида «  /…:» из блока paths спецификации OpenAPI
// (плоский разбор без YAML-библиотеки), отфильтрованные по разделам, важным
// для «чтобы не блокировал»: контент-фильтр, IPS, файрвол.
func idecoSpecPaths(spec []byte) []string {
	inPaths := false
	var out []string
	for _, line := range strings.Split(string(spec), "\n") {
		switch {
		case strings.HasPrefix(line, "paths:"):
			inPaths = true
		case inPaths && len(line) >= 2 && line[0] != ' ' && line[1] != ' ':
			inPaths = false
		}
		if !inPaths {
			continue
		}
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "/") || !strings.HasSuffix(line, ":") {
			continue
		}
		path := strings.TrimSuffix(t, ":")
		low := strings.ToLower(path)
		if strings.Contains(low, "content-filter") || strings.Contains(low, "content_filter") ||
			strings.Contains(low, "ips") || strings.Contains(low, "intrusion") ||
			strings.Contains(low, "firewall") || strings.Contains(low, "userstat") {
			out = append(out, path)
		}
	}
	sort.Strings(out)
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}
