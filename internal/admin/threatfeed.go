package admin

// Обстановка с угрозами «на момент выгрузки» (1.0.306). Просьба владельца:
// «В презентацию необходимо добавить сноски с сайтов Касперский и других
// тематических о текущем состоянии по заражениям и вирусную активность.
// Данная информация должна быть актуальна на момент выгрузки презентации».
//
// Источники — открытые ленты, которые сервер панели читает сам (не браузер):
//   - Securelist — исследования «Лаборатории Касперского» (RSS);
//   - блог «Лаборатории Касперского» (RSS);
//   - новости Anti-Malware.ru (RSS);
//   - каталог CISA Known Exploited Vulnerabilities — уязвимости, которые
//     уже используются в реальных атаках (JSON). Он же нужен разделу
//     «Контроль уязвимостей» (vulns.go): какие из них касаются ролей,
//     поднятых на серверах клиентов.
//
// Безопасность и отказоустойчивость:
//   - только https, не более 5 перенаправлений и тоже только на https,
//     ограничение размера ответа, таймаут на каждый источник; запросы идут
//     параллельно и вне a.mu — зависший сайт не тормозит панель;
//   - из лент берутся только заголовок, ссылка и дата; HTML не переносится,
//     ссылка — только на сайт самого источника (https), иначе отбрасывается;
//     в странице всё экранируется (present.js / vulns.js);
//   - кэш в памяти и в threatfeeds.json: без интернета презентация и отчёт
//     показывают последние известные данные с датой, когда они получены;
//     ошибка одного источника не мешает остальным;
//   - переключатель «Новости об угрозах и каталог CISA KEV» в
//     «Безопасность» (Settings.ThreatFeedsOff) выключает запросы вовсе.

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// tfSource — лента новостей об угрозах.
type tfSource struct {
	ID, Name, Site, URL string
	Max                 int64 // предел размера ответа
}

var tfSources = []tfSource{
	{"securelist", "Securelist — «Лаборатория Касперского»", "securelist.ru", "https://securelist.ru/feed/", 6 << 20},
	{"kaspersky", "Блог «Лаборатории Касперского»", "kaspersky.ru", "https://www.kaspersky.ru/blog/feed/", 4 << 20},
	{"antimalware", "Anti-Malware.ru", "anti-malware.ru", "https://www.anti-malware.ru/news/feed", 4 << 20},
}

const (
	tfKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	tfKEVName = "CISA — каталог эксплуатируемых уязвимостей (KEV)"
	tfKEVMax  = 24 << 20
	tfItemsN  = 6 // заголовков с каждой ленты
)

// threatFeedGet подменяется в тестах.
var threatFeedGet = func(ctx context.Context, u string, max int64) ([]byte, error) {
	cl := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("слишком много перенаправлений")
		}
		if r.URL.Scheme != "https" {
			return errors.New("перенаправление не на https")
		}
		return nil
	}}
	if !strings.HasPrefix(u, "https://") {
		return nil, errors.New("только https")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Zentrix-CSL-threatfeed/1.0")
	req.Header.Set("Accept", "application/rss+xml, application/xml, application/json;q=0.9, */*;q=0.5")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}

// TFItem — заголовок новости ленты.
type TFItem struct {
	Title string    `json:"title"`
	Link  string    `json:"link,omitempty"`
	Time  time.Time `json:"time"`
}

// TFFeed — состояние одной ленты.
type TFFeed struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Site    string    `json:"site"`
	Items   []TFItem  `json:"items,omitempty"`
	At      time.Time `json:"at,omitempty"`    // когда получены Items
	Tried   time.Time `json:"tried,omitempty"` // последняя попытка
	Err     string    `json:"err,omitempty"`
	Offline bool      `json:"offline,omitempty"` // Items — из кэша: свежая загрузка не удалась
}

// KEVEntry — уязвимость каталога CISA KEV (только нужные поля).
type KEVEntry struct {
	CVE     string `json:"cve"`
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Name    string `json:"name"`
	Added   string `json:"added"` // YYYY-MM-DD
	Desc    string `json:"desc,omitempty"`
	Ransom  bool   `json:"ransom,omitempty"` // known ransomware campaign use
}

// threatFeeds — кэш лент (свой мьютекс, не a.mu).
type threatFeeds struct {
	mu      sync.Mutex
	loaded  bool
	Feeds   map[string]*TFFeed `json:"feeds"`
	KEV     []KEVEntry         `json:"kev,omitempty"`
	KEVVer  string             `json:"kevVer,omitempty"`
	KEVAt   time.Time          `json:"kevAt,omitempty"`
	KEVTry  time.Time          `json:"kevTry,omitempty"`
	KEVErr  string             `json:"kevErr,omitempty"`
	running map[string]chan struct{}
}

func (a *App) tfLoadLocked() {
	if a.tf.loaded {
		return
	}
	a.tf.loaded = true
	if a.dir != "" {
		if b, err := os.ReadFile(filepath.Join(a.dir, "threatfeeds.json")); err == nil {
			var x threatFeeds
			if json.Unmarshal(b, &x) == nil {
				a.tf.Feeds, a.tf.KEV, a.tf.KEVVer, a.tf.KEVAt, a.tf.KEVErr = x.Feeds, x.KEV, x.KEVVer, x.KEVAt, x.KEVErr
			}
		}
	}
	if a.tf.Feeds == nil {
		a.tf.Feeds = map[string]*TFFeed{}
	}
}

func (a *App) tfSaveLocked() {
	if a.dir == "" {
		return
	}
	b, err := json.Marshal(&a.tf)
	if err == nil {
		writeFileAtomic(filepath.Join(a.dir, "threatfeeds.json"), b)
	}
}

var tfSpaceRe = regexp.MustCompile(`\s+`)
var tfTagRe = regexp.MustCompile(`<[^>]{0,400}>`)

// tfText — одна строка без разметки, не длиннее n символов.
func tfText(s string, n int) string {
	s = tfTagRe.ReplaceAllString(s, " ")
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 0x7f || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return ' '
		}
		return r
	}, s)
	return trimRunes(strings.TrimSpace(tfSpaceRe.ReplaceAllString(s, " ")), n)
}

// tfLink — ссылка новости: только https на сайт самого источника.
func tfLink(raw, site string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil {
		return ""
	}
	if u.Scheme == "http" {
		u.Scheme = "https"
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme != "https" || (host != site && !strings.HasSuffix(host, "."+site)) {
		return ""
	}
	return u.String()
}

var tfDateLayouts = []string{time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", time.RFC3339}

func tfParseRSS(b []byte, site string, n int) ([]TFItem, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	d.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		if l := strings.ToLower(label); l == "utf-8" || l == "utf8" || l == "" {
			return in, nil
		}
		return nil, fmt.Errorf("кодировка %s не поддерживается", label)
	}
	var out []TFItem
	for len(out) < n {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			if len(out) > 0 { // лента обрезана пределом размера — уже прочитанного хватает
				break
			}
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || (se.Name.Local != "item" && se.Name.Local != "entry") {
			continue
		}
		var it struct {
			Title   string `xml:"title"`
			Pub     string `xml:"pubDate"`
			Updated string `xml:"updated"`
			Links   []struct {
				Href string `xml:"href,attr"` // Atom
				Text string `xml:",chardata"` // RSS
			} `xml:"link"`
		}
		if err := d.DecodeElement(&it, &se); err != nil {
			break
		}
		link := ""
		for _, l := range it.Links {
			if link = strings.TrimSpace(l.Text); link == "" {
				link = l.Href
			}
			if link != "" {
				break
			}
		}
		x := TFItem{Title: tfText(it.Title, 200), Link: tfLink(link, site)}
		ds := strings.TrimSpace(it.Pub)
		if ds == "" {
			ds = strings.TrimSpace(it.Updated)
		}
		for _, l := range tfDateLayouts {
			if t, err := time.Parse(l, ds); err == nil {
				x.Time = t
				break
			}
		}
		if x.Title != "" {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("в ленте нет новостей")
	}
	return out, nil
}

func tfParseKEV(b []byte) (ver string, list []KEVEntry, err error) {
	var x struct {
		Version string `json:"catalogVersion"`
		Vulns   []struct {
			CVE     string `json:"cveID"`
			Vendor  string `json:"vendorProject"`
			Product string `json:"product"`
			Name    string `json:"vulnerabilityName"`
			Added   string `json:"dateAdded"`
			Desc    string `json:"shortDescription"`
			Ransom  string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &x); err != nil {
		return "", nil, err
	}
	if len(x.Vulns) == 0 {
		return "", nil, errors.New("каталог пуст")
	}
	for _, v := range x.Vulns {
		if _, err := time.Parse("2006-01-02", v.Added); err != nil || v.CVE == "" {
			continue
		}
		list = append(list, KEVEntry{CVE: tfText(v.CVE, 32), Vendor: tfText(v.Vendor, 60), Product: tfText(v.Product, 80), Name: tfText(v.Name, 160),
			Added: v.Added, Desc: tfText(v.Desc, 260), Ransom: strings.EqualFold(strings.TrimSpace(v.Ransom), "Known")})
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].Added > list[j].Added })
	return tfText(x.Version, 32), list, nil
}

// tfOnce — одна загрузка источника за раз (параллельные запросы ждут её).
func (a *App) tfOnce(id string, fn func()) {
	a.tf.mu.Lock()
	if a.tf.running == nil {
		a.tf.running = map[string]chan struct{}{}
	}
	if ch, ok := a.tf.running[id]; ok {
		a.tf.mu.Unlock()
		<-ch
		return
	}
	ch := make(chan struct{})
	a.tf.running[id] = ch
	a.tf.mu.Unlock()
	defer func() {
		a.tf.mu.Lock()
		delete(a.tf.running, id)
		a.tf.mu.Unlock()
		close(ch)
	}()
	fn()
}

// tfRetry — после ошибки источник не дёргается чаще, чем раз в 10 минут.
const tfRetry = 10 * time.Minute

// refreshThreatFeeds обновляет ленты старше maxAge (news) и каталог KEV
// старше kevAge (0 — не трогать). Ждёт не дольше wait; что не успело —
// догружается в фоне и попадёт в следующую выгрузку.
func (a *App) refreshThreatFeeds(news, kevAge, wait time.Duration) {
	a.mu.RLock()
	off := a.data.Settings.ThreatFeedsOff
	a.mu.RUnlock()
	if off {
		return
	}
	now := time.Now()
	var jobs []func()
	a.tf.mu.Lock()
	a.tfLoadLocked()
	if news > 0 {
		for _, src := range tfSources {
			src := src
			f := a.tf.Feeds[src.ID]
			if f != nil && (now.Sub(f.At) < news || now.Sub(f.Tried) < tfRetry && f.Err != "") {
				continue
			}
			jobs = append(jobs, func() { a.tfOnce(src.ID, func() { a.tfFetchFeed(src) }) })
		}
	}
	if kevAge > 0 && now.Sub(a.tf.KEVAt) >= kevAge && !(now.Sub(a.tf.KEVTry) < tfRetry && a.tf.KEVErr != "") {
		jobs = append(jobs, func() { a.tfOnce("kev", a.tfFetchKEV) })
	}
	a.tf.mu.Unlock()
	if len(jobs) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func(j func()) { defer wg.Done(); j() }(j)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(wait):
	}
}

func (a *App) tfFetchFeed(src tfSource) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	b, err := threatFeedGet(ctx, src.URL, src.Max)
	var items []TFItem
	if err == nil {
		items, err = tfParseRSS(b, src.Site, tfItemsN)
	}
	a.tf.mu.Lock()
	defer a.tf.mu.Unlock()
	f := a.tf.Feeds[src.ID]
	if f == nil {
		f = &TFFeed{ID: src.ID}
		a.tf.Feeds[src.ID] = f
	}
	f.Name, f.Site, f.Tried = src.Name, src.Site, time.Now()
	if err != nil {
		f.Err = tfText(err.Error(), 160)
		f.Offline = len(f.Items) > 0
	} else {
		f.Items, f.At, f.Err, f.Offline = items, f.Tried, "", false
	}
	a.tfSaveLocked()
}

func (a *App) tfFetchKEV() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b, err := threatFeedGet(ctx, tfKEVURL, tfKEVMax)
	var ver string
	var list []KEVEntry
	if err == nil {
		ver, list, err = tfParseKEV(b)
	}
	a.tf.mu.Lock()
	defer a.tf.mu.Unlock()
	a.tf.KEVTry = time.Now()
	if err != nil {
		a.tf.KEVErr = tfText(err.Error(), 160)
	} else {
		a.tf.KEV, a.tf.KEVVer, a.tf.KEVAt, a.tf.KEVErr = list, ver, a.tf.KEVTry, ""
	}
	a.tfSaveLocked()
}

// TFFoot — сноска со ссылкой на источник для презентации.
type TFFoot struct {
	Src   string `json:"src"`
	Site  string `json:"site"`
	Title string `json:"title"`
	Link  string `json:"link,omitempty"`
	Date  string `json:"date"` // 02.01.2006
	Fresh bool   `json:"fresh"`
}

// KEVSum — сводка каталога CISA KEV за окно дней.
type KEVSum struct {
	Ver      string     `json:"ver,omitempty"`
	At       string     `json:"at,omitempty"` // когда получен каталог
	Days     int        `json:"days"`
	Added    int        `json:"added"`
	Ransom   int        `json:"ransom"`
	MS       int        `json:"ms"` // Microsoft
	Total    int        `json:"total"`
	Vendors  []anCount  `json:"vendors,omitempty"`
	Latest   []KEVEntry `json:"latest,omitempty"`
	Offline  bool       `json:"offline,omitempty"`
	Disabled bool       `json:"disabled,omitempty"`
}

// threatSnapshot — копия кэша для страницы (под tf.mu).
func (a *App) threatSnapshot(now time.Time, kevDays int) (feeds []TFFeed, kev KEVSum, list []KEVEntry) {
	a.tf.mu.Lock()
	defer a.tf.mu.Unlock()
	a.tfLoadLocked()
	for _, src := range tfSources {
		if f := a.tf.Feeds[src.ID]; f != nil {
			c := *f
			c.Items = append([]TFItem(nil), f.Items...)
			if c.Name == "" {
				c.Name, c.Site = src.Name, src.Site
			}
			feeds = append(feeds, c)
		}
	}
	list = a.tf.KEV
	kev = kevSummary(list, now, kevDays)
	kev.Ver = a.tf.KEVVer
	if !a.tf.KEVAt.IsZero() {
		kev.At = a.tf.KEVAt.Local().Format("02.01.2006 15:04")
	}
	kev.Offline = a.tf.KEVErr != "" && len(list) > 0
	return feeds, kev, list
}

func kevSummary(list []KEVEntry, now time.Time, days int) KEVSum {
	s := KEVSum{Days: days, Total: len(list)}
	from := now.AddDate(0, 0, -days).Format("2006-01-02")
	vend := map[string]int{}
	for _, e := range list {
		if e.Added < from {
			continue
		}
		s.Added++
		if e.Ransom {
			s.Ransom++
		}
		if strings.EqualFold(e.Vendor, "Microsoft") {
			s.MS++
		}
		vend[e.Vendor]++
		if len(s.Latest) < 6 {
			s.Latest = append(s.Latest, e)
		}
	}
	for v, n := range vend {
		s.Vendors = append(s.Vendors, anCount{ID: v, Title: v, N: n})
	}
	sort.Slice(s.Vendors, func(i, j int) bool {
		if s.Vendors[i].N != s.Vendors[j].N {
			return s.Vendors[i].N > s.Vendors[j].N
		}
		return s.Vendors[i].Title < s.Vendors[j].Title
	})
	if len(s.Vendors) > 6 {
		s.Vendors = s.Vendors[:6]
	}
	return s
}

// threatFoots — сноски для презентации: свежие заголовки всех лент по
// очереди (самые новые первыми), не больше n.
func threatFoots(feeds []TFFeed, now time.Time, n int) []TFFoot {
	var out []TFFoot
	for i := 0; i < tfItemsN && len(out) < n; i++ {
		for _, f := range feeds {
			if i >= len(f.Items) || len(out) >= n {
				continue
			}
			it := f.Items[i]
			if !it.Time.IsZero() && now.Sub(it.Time) > 120*24*time.Hour {
				continue // старше 4 месяцев — уже не «текущая обстановка»
			}
			d := "дата не указана"
			if !it.Time.IsZero() {
				d = it.Time.Local().Format("02.01.2006")
			}
			out = append(out, TFFoot{Src: f.Name, Site: f.Site, Title: it.Title, Link: it.Link, Date: d, Fresh: !f.Offline})
		}
	}
	return out
}
