package admin

// Автоустановка агента на новые компьютеры сети (1.0.117).
//
// Пока включена (кнопка «Автоустановка агентов» на вкладке «Устройства»
// клиента), каждое новое устройство — появившееся после первого
// сканирования и не добавленное в мониторинг — автоматически получает
// агента Zentrix CSL: команда «install-agent» уходит главному агенту
// клиента тем же путём, что и ручная установка (install.go), с логином
// и паролем из настроек. Пароль хранится в файле данных сервера (как
// RustDeskPassword) и уходит главному агенту только по TLS.
//
// Кто пропускается («новый компьютер, а не сервер»):
//   - сам сервер Zentrix CSL — его адреса (selfIPs) ставить агента не
//     нужно;
//   - узлы в мониторинге и компьютеры, где агент уже работает — их
//     проверяет installTargetLocked;
//   - ИБП и принтеры (SNMP), ESXi и iDRAC/iLO (HW) — не «компьютеры»;
//   - устройства без открытого SMB (порт 445) — похоже, не Windows.
//
// Попытки держатся в памяти (App.autoTries): после перезапуска
// Zentrix CSL установка начнётся заново — проверка «агент уже работает»
// не даст поставить второй. Между попытками на одном устройстве пауза
// autoCooldown; после autoMaxFails неудач устройство остаётся в списке
// «новых», но установки прекращаются (см. журнал) — ручная кнопка
// «⬇ Агент» при этом работает как раньше.

import (
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	// autoCooldown: пауза между попытками автоустановки на одном
	// устройстве — отчёт агента приходит часто, спамить не нужно.
	autoCooldown = 5 * time.Minute
	// autoMaxFails: после стольких неудач подряд сдаёмся (причина — в
	// журнале); устройство остаётся «новым» для ручной установки.
	autoMaxFails = 3
)

// autoTry: попытка автоустановки на одно устройство (в памяти).
type autoTry struct {
	N    int       // attempts
	Last time.Time // last attempt
	Done bool      // установлено или сдались — не пробуем снова
	Why  string    // последняя причина неудачи
}

func autoKey(clientID, devKey string) string { return clientID + "|" + devKey }

// selfIPs: адреса этого компьютера — автоустановка на них не идёт
// (серверу Zentrix CSL агент не нужен).
func (a *App) selfIPs() map[string]bool {
	out := map[string]bool{}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, sa := range addrs {
			if n, ok := sa.(*net.IPNet); ok {
				if v := n.IP.To4(); v != nil {
					out[v.String()] = true
				}
			}
		}
	}
	return out
}

// autoEligibleLocked: можно ли пробовать установку на устройство.
// Неверная конфигурация (нет TLS, пустые логин/пароль) — в журнал один
// раз на причину (autoWarned), а не при каждом отчёте.
func (a *App) autoEligibleLocked(c *Client, d *LanDevice, monitored map[string]bool) bool {
	s := a.data.Settings
	switch {
	case !s.AutoInstallOn:
		return false
	case !d.New || monitored[d.IP]:
		return false
	case net.ParseIP(d.IP).To4() == nil:
		return false
	case d.HW != "":
		return false // ESXi / iDRAC / iLO — не «компьютер»
	case d.SNMP != "":
		return false // ИБП или принтер — не «компьютер»
	case !d.SMB:
		return false // нет признака Windows — не ставим вслепую
	case a.selfIPs()[d.IP]:
		return false // серверу Zentrix CSL агент не нужен
	}
	if err := a.installLoginErr(s.AutoInstallUser, s.AutoInstallPass); err != nil {
		if a.autoWarned != err.Error() {
			a.autoWarned = err.Error()
			a.logLocked("warning", c.ID, "Автоустановка агента включена, но работать не будет", err.Error())
		}
		return false
	}
	if t := a.autoTries[autoKey(c.ID, d.Key)]; t != nil {
		if t.Done || time.Since(t.Last) < autoCooldown {
			return false
		}
	}
	return true
}

// autoInstallLocked: одна попытка автоустановки. Вызывается из
// mergeLanLocked под мьютексом — после каждого отчёта агента, для
// каждого устройства, всё ещё отмеченного как новое.
func (a *App) autoInstallLocked(c *Client, d *LanDevice, monitored map[string]bool) {
	if !a.autoEligibleLocked(c, d, monitored) {
		return
	}
	if a.autoTries == nil {
		a.autoTries = map[string]*autoTry{}
	}
	key := autoKey(c.ID, d.Key)
	t := a.autoTries[key]
	if t == nil {
		t = &autoTry{}
		a.autoTries[key] = t
	}
	t.N++
	t.Last = time.Now()
	s := a.data.Settings
	v, err := a.startInstallLocked(c, d, s.AutoInstallUser, s.AutoInstallPass, false)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "уже выполняется"):
			t.N-- // параллельная попытка идёт — не считаем неудачей
		case strings.Contains(err.Error(), "уже работает агент"):
			t.Done = true // установился (например, вручную)
		default:
			t.Why = err.Error()
			if t.N == 1 {
				a.logLocked("warning", c.ID, "Автоустановка агента на "+devTitle(d), t.Why)
			}
			if t.N >= autoMaxFails {
				t.Done = true
				a.logLocked("warning", c.ID, "Автоустановка агента: "+devTitle(d)+" — попытки прекращены",
					fmt.Sprintf("%s. Устройство остаётся «новым»: установите вручную кнопкой «⬇ Агент» или отметьте «Известное».", t.Why))
			}
		}
		return
	}
	if j := a.installs[v.ID]; j != nil {
		j.Auto = true
	}
	t.Why = ""
	a.logLocked("info", c.ID, "Автоустановка агента на "+devTitle(d),
		fmt.Sprintf("Выполняет главный агент %s (учётная запись %s; сохранённый пароль используется автоматически).", v.Main, s.AutoInstallUser))
}

// autoTryView / autoStatus: состояние для модального окна кнопки.
type autoTryView struct {
	Client string    `json:"client"`
	Device string    `json:"device"`
	IP     string    `json:"ip"`
	N      int       `json:"n"`
	Last   time.Time `json:"last"`
	Done   bool      `json:"done"`
	Why    string    `json:"why,omitempty"`
}

type autoStatus struct {
	On      bool          `json:"on"`
	User    string        `json:"user,omitempty"`
	HasPass bool          `json:"hasPass"`
	Tries   []autoTryView `json:"tries"`
}

// apiAutoInstall: GET — состояние и попытки, POST — включение/выключение
// с логином и паролем. Пароль в GET не отдаётся (только hasPass); POST
// с пустым паролем сохранённый не затирает. Просмотр роли (workstation
// «только просмотр») POST запрещён общим правилом remoteForbidden.
func (a *App) apiAutoInstall(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		a.mu.RLock()
		s := a.data.Settings
		st := autoStatus{On: s.AutoInstallOn, User: s.AutoInstallUser, HasPass: s.AutoInstallPass != "", Tries: []autoTryView{}}
		for k, t := range a.autoTries {
			parts := strings.SplitN(k, "|", 2)
			if len(parts) != 2 {
				continue
			}
			v := autoTryView{N: t.N, Last: t.Last, Done: t.Done, Why: t.Why, IP: parts[1]}
			if c := a.findClient(parts[0]); c != nil {
				v.Client = c.Name
				v.Device = parts[1]
				if ls := a.lan[c.ID]; ls != nil {
					for _, d := range ls.Devices {
						if d.Key == parts[1] {
							v.Device = devTitle(d)
							break
						}
					}
				}
			}
			st.Tries = append(st.Tries, v)
		}
		a.mu.RUnlock()
		sort.Slice(st.Tries, func(i, j int) bool { return st.Tries[i].Last.After(st.Tries[j].Last) })
		writeJSON(w, st)
	case "POST":
		var req struct {
			On       bool   `json:"on"`
			User     string `json:"user"`
			Password string `json:"password"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		req.User = strings.TrimSpace(req.User)
		a.mu.Lock()
		pass := req.Password
		if pass == "" {
			pass = a.data.Settings.AutoInstallPass // пусто — оставить сохранённый
		}
		if req.On {
			// те же проверки, что и у ручной установки: TLS и заполненные
			// логин с паролем (installLoginErr)
			if err := a.installLoginErr(req.User, pass); err != nil {
				a.mu.Unlock()
				writeErr(w, 400, err.Error())
				return
			}
		}
		a.data.Settings.AutoInstallOn = req.On
		if req.User != "" { // пусто — оставить сохранённый (как пароль)
			a.data.Settings.AutoInstallUser = req.User
		}
		if pass != "" {
			a.data.Settings.AutoInstallPass = pass
		}
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, map[string]interface{}{"ok": true, "on": req.On})
	default:
		writeErr(w, 405, "метод не поддерживается")
	}
}
