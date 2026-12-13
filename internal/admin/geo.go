package admin

// Страна внешнего адреса для схемы трафика (1.0.143): ipwho.is (HTTPS, без
// ключа, ~60 запросов/мин — нам нужно несколько IP на тревогу; ответ на
// русском при lang=ru), запасной канал — api.country.is (только код страны).
// Сетевой вызов идёт вне a.mu; результат кэшируется на 7 дней, негатив — на
// час. В тестах внешний канал подменяется через geoFetchIP.

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type geoEntry struct {
	Country string
	CC      string
	Until   time.Time
}

// geoFetchIP — один запрос за страной (сырые данные провайдера).
var geoFetchIP = func(ip string) (string, string, error) {
	cl := &http.Client{Timeout: 6 * time.Second}
	// ipwho.is: country на русском при lang=ru, country_code — двухбуквенный.
	var r struct {
		Success bool   `json:"success"`
		Country string `json:"country"`
		CC      string `json:"country_code"`
	}
	resp, err := cl.Get("https://ipwho.is/" + ip + "?lang=ru")
	if err == nil {
		json.NewDecoder(resp.Body).Decode(&r)
		resp.Body.Close()
		if r.Success && (r.Country != "" || r.CC != "") {
			return r.Country, r.CC, nil
		}
	}
	// запасной провайдер: только код страны.
	var r2 struct {
		Country string `json:"country"`
	}
	resp2, err2 := cl.Get("https://api.country.is/" + ip)
	if err2 != nil {
		return "", "", fmt.Errorf("geo: %w", err2)
	}
	defer resp2.Body.Close()
	json.NewDecoder(resp2.Body).Decode(&r2)
	if r2.Country == "" {
		return "", "", fmt.Errorf("geo: страна не найдена")
	}
	return "", r2.Country, nil
}

// ruCountry — код страны → русское название; если кода нет или словарь не
// знает — берём название провайдера (на русском от ipwho.is, иначе англ.).
func ruCountry(cc, fallback string) string {
	if c, ok := geoCC[cc]; ok {
		return c
	}
	return fallback
}

// apiGeo: GET /api/geo?ip=… → {"country":"США","cc":"US"} (локальные адреса —
// пустая строка, без сетевого запроса).
func (a *App) apiGeo(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	p := net.ParseIP(ip)
	if p == nil || p.IsPrivate() || p.IsLoopback() || p.IsLinkLocalUnicast() {
		writeJSON(w, map[string]string{"country": "", "cc": ""})
		return
	}
	now := time.Now()
	a.geoMu.Lock()
	if e, ok := a.geoCache[ip]; ok && now.Before(e.Until) {
		c, cc := e.Country, e.CC
		a.geoMu.Unlock()
		writeJSON(w, map[string]string{"country": c, "cc": cc})
		return
	}
	a.geoMu.Unlock()
	c, cc, err := geoFetchIP(ip) // вне a.mu: HTTP до 6с
	if err != nil {
		c, cc = "", ""
	}
	c = ruCountry(cc, c)
	until := now.Add(7 * 24 * time.Hour)
	if c == "" && cc == "" {
		until = time.Now().Add(time.Hour) // негатив — на час
	}
	a.geoMu.Lock()
	if a.geoCache == nil {
		a.geoCache = map[string]geoEntry{}
	}
	a.geoCache[ip] = geoEntry{Country: c, CC: cc, Until: until}
	a.geoMu.Unlock()
	writeJSON(w, map[string]string{"country": c, "cc": cc})
}

// geoCC — коды стран → русские названия (по данным ipwho.is; если страна
// неизвестна словарю — остаётся название провайдера).
var geoCC = map[string]string{
	"AD": "Андорра", "AE": "ОАЭ", "AF": "Афганистан", "AG": "Антигуа и Барбуда",
	"AL": "Албания", "AM": "Армения", "AO": "Ангола", "AR": "Аргентина",
	"AT": "Австрия", "AU": "Австралия", "AZ": "Азербайджан", "BA": "Босния и Герцеговина",
	"BD": "Бангладеш", "BE": "Бельгия", "BF": "Буркина-Фасо", "BG": "Болгария",
	"BH": "Бахрейн", "BI": "Бурунди", "BJ": "Бенин", "BN": "Бруней",
	"BO": "Боливия", "BR": "Бразилия", "BS": "Багамы", "BT": "Бутан",
	"BW": "Ботсвана", "BY": "Беларусь", "BZ": "Белиз", "CA": "Канада",
	"CD": "ДР Конго", "CF": "Центральноафриканская Республика", "CG": "Конго",
	"CH": "Швейцария", "CI": "Кот-д’Ивуар", "CL": "Чили", "CM": "Камерун",
	"CN": "Китай", "CO": "Колумбия", "CR": "Коста-Рика", "CU": "Куба",
	"CY": "Кипр", "CZ": "Чехия", "DE": "Германия", "DJ": "Джибути",
	"DK": "Дания", "DM": "Доминика", "DO": "Доминикана", "DZ": "Алжир",
	"EC": "Эквадор", "EE": "Эстония", "EG": "Египет", "ER": "Эритрея",
	"ES": "Испания", "ET": "Эфиопия", "FI": "Финляндия", "FJ": "Фиджи",
	"FR": "Франция", "GA": "Габон", "GB": "Великобритания", "GD": "Гренада",
	"GE": "Грузия", "GH": "Гана", "GM": "Гамбия", "GN": "Гвинея",
	"GQ": "Экваториальная Гвинея", "GR": "Греция", "GT": "Гватемала", "GW": "Гвинея-Бисау",
	"GY": "Гайана", "HN": "Гондурас", "HR": "Хорватия", "HT": "Гаити",
	"HU": "Венгрия", "ID": "Индонезия", "IE": "Ирландия", "IL": "Израиль",
	"IN": "Индия", "IQ": "Ирак", "IR": "Иран", "IS": "Исландия",
	"IT": "Италия", "JM": "Ямайка", "JO": "Иордания", "JP": "Япония",
	"KE": "Кения", "KG": "Киргизия", "KH": "Камбоджа", "KI": "Кирибати",
	"KM": "Коморы", "KN": "Сент-Китс и Невис", "KP": "КНДР", "KR": "Южная Корея",
	"KW": "Кувейт", "KZ": "Казахстан", "LA": "Лаос", "LB": "Ливан",
	"LC": "Сент-Люсия", "LI": "Лихтенштейн", "LK": "Шри-Ланка", "LR": "Либерия",
	"LS": "Лесото", "LT": "Литва", "LU": "Люксембург", "LV": "Латвия",
	"LY": "Ливия", "MA": "Марокко", "MC": "Монако", "MD": "Молдавия",
	"ME": "Черногория", "MG": "Мадагаскар", "MK": "Северная Македония", "ML": "Мали",
	"MM": "Мьянма", "MN": "Монголия", "MR": "Мавритания", "MT": "Мальта",
	"MU": "Маврикий", "MV": "Мальдивы", "MW": "Малави", "MX": "Мексика",
	"MY": "Малайзия", "MZ": "Мозамбик", "NA": "Намибия", "NE": "Нигер",
	"NG": "Нигерия", "NI": "Никарагуа", "NL": "Нидерланды", "NO": "Норвегия",
	"NP": "Непал", "NZ": "Новая Зеландия", "OM": "Оман", "PA": "Панама",
	"PE": "Перу", "PG": "Папуа — Новая Гвинея", "PH": "Филиппины", "PK": "Пакистан",
	"PL": "Польша", "PR": "Пуэрто-Рико", "PS": "Палестина", "PT": "Португалия",
	"PY": "Парагвай", "QA": "Катар", "RO": "Румыния", "RS": "Сербия",
	"RU": "Россия", "RW": "Руанда", "SA": "Саудовская Аравия", "SB": "Соломоновы Острова",
	"SC": "Сейшельские Острова", "SD": "Судан", "SE": "Швеция", "SG": "Сингапур",
	"SI": "Словения", "SK": "Словакия", "SL": "Сьерра-Леоне", "SM": "Сан-Марино",
	"SN": "Сенегал", "SO": "Сомали", "SR": "Суринам", "SS": "Южный Судан",
	"ST": "Сан-Томе и Принсипи", "SV": "Сальвадор", "SY": "Сирия", "SZ": "Эсватини",
	"TD": "Чад", "TG": "Того", "TH": "Таиланд", "TJ": "Таджикистан",
	"TL": "Восточный Тимор", "TM": "Туркменистан", "TN": "Тунис", "TO": "Тонга",
	"TR": "Турция", "TT": "Тринидад и Тобаго", "TW": "Тайвань", "TZ": "Танзания",
	"UA": "Украина", "UG": "Уганда", "US": "США", "UY": "Уругвай",
	"UZ": "Узбекистан", "VC": "Сент-Винсент и Гренадины", "VE": "Венесуэла",
	"VN": "Вьетнам", "VU": "Вануату", "YE": "Йемен", "ZA": "ЮАР",
	"ZM": "Замбия", "ZW": "Зимбабве",
}
