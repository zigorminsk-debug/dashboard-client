package admin

// Обезличивание имён в промптах Google ИИ (aiesxi.go, vmjournal.go) — запрос
// владельца (1.0.251): «я просил убирать все названия для отправки на анализ,
// например нумеруй по списку: сервер 1, 2, 3». Наружу (в Google) уходят
// только «ВМ 1», «Хранилище 2», «Хост» и «внутр.адрес»; соответствие номеров
// реальным именам остаётся в панели (AILegend) и показывается под ответом
// ИИ строкой-расшифровкой — иначе рекомендация «ужать ВМ 4» неприменима.
//
// Нумерация сквозная по всему промпту: ВМ получает номер один раз — в порядке
// появления в данных (работающие по убыванию потребления, затем консолидация
// и сверка с гостями) — и фигурирует под ним во всех разделах, чтобы разделы
// не противоречили друг другу.

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// reAIIP — внутренние IPv4-адреса (в текстах тревог бывает адрес узла):
// наружу не уходят.
var reAIIP = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)

// сшивка после подстановки: тревога «ВМ app01: …» превращается в
// «ВМ ВМ 1: …» — дубль родового слова убираем (тоже «хранилище Хранилище 1»).
var (
	reAIDupVM = regexp.MustCompile(`(?i)ВМ[ \t]+ВМ[ \t]*([№0-9])`)
	reAIDupDS = regexp.MustCompile(`(?i)хранилище[ \t]+Хранилище[ \t]*([№0-9])`)
	reAIDupH  = regexp.MustCompile(`(?i)хост[ \t]+Хост\b`)
)

type aiNames struct {
	vms   map[string]string // имя ВМ → «ВМ N»
	dss   map[string]string // имя хранилища → «Хранилище N»
	host  string            // имя узла (замена на «Хост» в текстах тревог)
	hide  map[string]string // имена вне промпта → «(имя скрыто)» в тревогах
	vmN   int
	dsN   int
	vmLeg []string // «ВМ 1 = имя» в порядке номеров
	dsLeg []string // «Хранилище 1 = имя»
}

func newAINames() *aiNames {
	return &aiNames{vms: map[string]string{}, dss: map[string]string{}}
}

// hideUnknown — имена, которых нет в самом промпте (выключенная ВМ,
// хранилище без дефицита): в текстах тревог всё равно заменяются, чтобы
// ничего не утекло, но в легенду не попадают — их номеров не существует.
func (n *aiNames) hideUnknown(names []string) {
	if n.hide == nil {
		n.hide = map[string]string{}
	}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || n.vms[name] != "" || n.dss[name] != "" {
			continue
		}
		n.hide[name] = "(имя скрыто)"
	}
}

// setHost — имя узла для mask(); наружу идёт просто «Хост».
func (n *aiNames) setHost(name string) {
	n.host = strings.TrimSpace(name)
}

// vm — номер ВМ: «ВМ 1», «ВМ 2», …; имя запоминается для легенды.
func (n *aiNames) vm(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "ВМ"
	}
	if a, ok := n.vms[name]; ok {
		return a
	}
	n.vmN++
	a := fmt.Sprintf("ВМ %d", n.vmN)
	n.vms[name] = a
	n.vmLeg = append(n.vmLeg, a+" = "+name)
	return a
}

// ds — номер хранилища: «Хранилище 1», «Хранилище 2», …
func (n *aiNames) ds(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "Хранилище"
	}
	if a, ok := n.dss[name]; ok {
		return a
	}
	n.dsN++
	a := fmt.Sprintf("Хранилище %d", n.dsN)
	n.dss[name] = a
	n.dsLeg = append(n.dsLeg, a+" = "+name)
	return a
}

// mask — вычистить готовый текст (тревоги узла): имена ВМ/хранилищ/узла и
// внутренние IP-адреса заменяются на обезличенные обозначения.
func (n *aiNames) mask(text string) string {
	out := text
	// длинные имена первыми — чтобы «web01» не съел кусок «web01-db»
	type kv struct{ k, v string }
	var all []kv
	for k, v := range n.vms {
		all = append(all, kv{k, v})
	}
	for k, v := range n.dss {
		all = append(all, kv{k, v})
	}
	if n.host != "" {
		all = append(all, kv{n.host, "Хост"})
	}
	for k, v := range n.hide {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool { return len(all[i].k) > len(all[j].k) })
	for _, p := range all {
		if p.k == "" {
			continue
		}
		re, err := regexp.Compile("(?i)" + regexp.QuoteMeta(p.k))
		if err != nil {
			out = strings.ReplaceAll(out, p.k, p.v)
			continue
		}
		out = re.ReplaceAllString(out, p.v)
	}
	out = reAIIP.ReplaceAllString(out, "внутр.адрес")
	out = reAIDupVM.ReplaceAllString(out, "ВМ $1")
	out = reAIDupDS.ReplaceAllString(out, "Хранилище $1")
	out = reAIDupH.ReplaceAllString(out, "Хост")
	return out
}

// legend — расшифровка номеров для панели («ВМ 1 = db01; Хранилище 1 = ds1»).
// В Google не отправляется: хранится в AILegend рядом с ответом.
func (n *aiNames) legend() string {
	parts := append(append([]string{}, n.vmLeg...), n.dsLeg...)
	return strings.Join(parts, "; ")
}
