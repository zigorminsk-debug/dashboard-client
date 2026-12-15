package admin

// Репутация внешних адресов (1.0.161): насколько адрес, к которому
// обращается хост, известен как атакующий — AlienVault OTX (HTTPS, без
// ключа): сколько угрозных «пульсов» упоминает IP (сканы, ботнеты,
// списки малвари) и их названия. Провайдер подменяется в тестах через
// reptFetchIP; кэш — 7 дней, ошибки сети — на час. Сетевой вызов идёт
// вне a.mu (как geo.go); на схеме трафика адреса с bad рисуются красным
// со знаком ⚠, в журнале клиента появляется запись warning.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// repBadMin — столько и больше упоминаний в угрозных пульсах = опасный
// адрес (0 упоминаний у чистых IP, у «сомнительных» — единицы).
const repBadMin = 5

type repEntry struct {
	Count   int
	Names   []string
	Bad     bool
	Unknown bool // данных нет (сеть недоступна или ответ не разобран)
	Until   time.Time
}

// reptFetchIP — один запрос за репутацией (сырые данные провайдера).
var reptFetchIP = func(ip string) (int, []string, error) {
	cl := &http.Client{Timeout: 6 * time.Second}
	resp, err := cl.Get("https://otx.alienvault.com/api/v1/indicators/IPv4/" + ip + "/general")
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, nil, fmt.Errorf("rept: HTTP %d", resp.StatusCode)
	}
	var r struct {
		PulseInfo struct {
			Count  int `json:"count"`
			Pulses []struct {
				Name string `json:"name"`
			} `json:"pulses"`
		} `json:"pulse_info"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return 0, nil, err
	}
	var names []string
	for _, p := range r.PulseInfo.Pulses {
		if p.Name != "" && len(names) < 3 {
			names = append(names, p.Name)
		}
	}
	return r.PulseInfo.Count, names, nil
}

// reputation: репутация адреса с кэшем. Ошибка канала не считается
// «чистым адресом» — Unknown=true (неизвестно ≠ чисто).
func (a *App) reputation(ip string) repEntry {
	now := time.Now()
	a.repMu.Lock()
	if e, ok := a.repCache[ip]; ok && now.Before(e.Until) {
		a.repMu.Unlock()
		return e
	}
	a.repMu.Unlock()
	count, names, err := reptFetchIP(ip) // вне a.mu: HTTP до 6с
	e := repEntry{Until: now.Add(7 * 24 * time.Hour)}
	if err != nil {
		e = repEntry{Unknown: true, Until: time.Now().Add(time.Hour)}
	} else {
		e.Count, e.Names, e.Bad = count, names, count >= repBadMin
	}
	a.repMu.Lock()
	if a.repCache == nil {
		a.repCache = map[string]repEntry{}
	}
	a.repCache[ip] = e
	a.repMu.Unlock()
	return e
}

// apiReputation: GET /api/reputation?ip=… → {"count":N,"names":[…],"bad":
// bool,"unknown":bool}. Локальные адреса — пусто, без сетевого запроса.
func (a *App) apiReputation(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	p := net.ParseIP(ip)
	if p == nil || p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast() {
		writeJSON(w, map[string]interface{}{"count": 0, "names": []string{}, "bad": false, "unknown": true, "local": true})
		return
	}
	e := a.reputation(ip)
	names := e.Names
	if names == nil {
		names = []string{}
	}
	writeJSON(w, map[string]interface{}{"count": e.Count, "names": names, "bad": e.Bad, "unknown": e.Unknown})
}
