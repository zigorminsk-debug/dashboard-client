package admin

// Опасные изменения карточки клиента (1.0.307).
//
// Аудит (PR #318) предлагал требовать код Google Authenticator и разрешение
// телефона на любое сохранение карточки клиента. Карточку правят постоянно
// (контакты, почта, папка установки программ) — подтверждение на каждое
// сохранение приучает нажимать «Разрешить» не глядя. Поэтому второй фактор
// нужен только для изменений, которые ослабляют защиту или скрывают
// проблемы: выключение контроля безопасности и файлов-приманок, разрешение
// RustDesk, отключение проверок и слежения за службами, новые окна
// обслуживания (тревоги молчат), удаление и выключение узлов, смена агента
// узла и команды SSH для резервной копии конфигурации.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// clientBodyMax — как у readJSON (server.go): больше сервер всё равно не примет.
const clientBodyMax = 20 << 20

// clientRiskLocked: список опасных изменений карточки из тела POST /api/clients
// (пустой — подтверждение не нужно). Под a.mu. Неразборчивое тело — не наше
// дело: apiSaveClient сам вернёт 400.
func (a *App) clientRiskLocked(body []byte) []string {
	var c Client
	if len(body) == 0 || json.Unmarshal(body, &c) != nil {
		return nil
	}
	old := a.findClient(c.ID)
	isNew := old == nil
	if isNew {
		old = &Client{}
	}
	var out []string
	if c.SecOff && !old.SecOff {
		out = append(out, "выключен контроль безопасности серверов")
	}
	if c.SecCanaryOff && !old.SecCanaryOff {
		out = append(out, "выключены файлы-приманки для шифровальщиков")
	}
	// у нового клиента RustDesk разрешён по умолчанию — это не изменение
	if !isNew && old.RustDeskOff && !c.RustDeskOff {
		out = append(out, "разрешена установка RustDesk (удалённый доступ)")
	}
	if add := riskAdded(cleanChecks(old.ChecksOff), cleanChecks(c.ChecksOff)); len(add) > 0 {
		for i, id := range add {
			for _, cc := range checkCats {
				if cc.ID == id {
					add[i] = cc.Title
					break
				}
			}
		}
		out = append(out, "отключены проверки: "+strings.Join(add, ", "))
	}
	if add := riskAdded(splitList(old.IgnoreServices), splitList(c.IgnoreServices)); len(add) > 0 {
		out = append(out, "не следить за службами: "+trimRunes(strings.Join(add, ", "), 200))
	}
	oldW := map[string]bool{}
	for _, w := range old.Maintenance {
		oldW[riskWindow(w)] = true
	}
	for _, w := range c.Maintenance {
		if k := riskWindow(w); !oldW[k] {
			out = append(out, "новое окно обслуживания "+w.From+"–"+w.To+" (тревоги в это время не приходят)")
			break
		}
	}
	newH := map[string]*Host{}
	for _, h := range c.Hosts {
		if h != nil && h.ID != "" {
			newH[h.ID] = h
		}
	}
	var gone []string
	for _, oh := range old.Hosts {
		nh := newH[oh.ID]
		switch {
		case nh == nil:
			gone = append(gone, "«"+oh.Name+"»")
		case oh.Enabled && !nh.Enabled:
			out = append(out, "выключен мониторинг узла «"+oh.Name+"»")
		}
		if nh != nil && nh.Agent != oh.Agent && oh.Agent != "" {
			out = append(out, "узел «"+oh.Name+"» проверяет другой агент")
		}
	}
	if len(gone) > 0 {
		sort.Strings(gone)
		out = append(out, fmt.Sprintf("удалены узлы (%d): %s", len(gone), trimRunes(strings.Join(gone, ", "), 200)))
	}
	oldH := map[string]*Host{}
	for _, h := range old.Hosts {
		oldH[h.ID] = h
	}
	for _, h := range c.Hosts {
		if h == nil || !h.Cfg || h.CfgType != "cmd" || strings.TrimSpace(h.CfgCmd) == "" {
			continue
		}
		if oh := oldH[h.ID]; oh == nil || oh.CfgCmd != h.CfgCmd || oh.CfgType != "cmd" {
			out = append(out, "команда SSH для узла «"+h.Name+"»: "+trimRunes(h.CfgCmd, 120))
		}
	}
	return out
}

// riskAdded — элементы b, которых нет в a (без учёта регистра).
func riskAdded(a, b []string) []string {
	have := map[string]bool{}
	for _, x := range a {
		have[strings.ToLower(strings.TrimSpace(x))] = true
	}
	var out []string
	for _, x := range b {
		if k := strings.ToLower(strings.TrimSpace(x)); k != "" && !have[k] {
			have[k] = true
			out = append(out, strings.TrimSpace(x))
		}
	}
	return out
}

func riskWindow(w MaintWindow) string {
	d := append([]int(nil), w.Days...)
	sort.Ints(d)
	return fmt.Sprint(d, strings.TrimSpace(w.From), strings.TrimSpace(w.To))
}
