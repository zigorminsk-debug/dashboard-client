package admin

// Шаблоны клиентов (1.0.255): клиенты однотипны (ESXi + SQL + RDP + Vinchin),
// и каждый новый заводится одними и теми же узлами, службами и правилами
// копий. Шаблон — обезличенная копия существующего клиента: переносятся
// структура и политики, НЕ переносятся индивидуальные данные (адреса,
// логины/пароли, ключи Vinchin, ключ агента, «Секреты», контакты, сроки,
// журнал работ). При применении остаётся вписать адреса и учётные записи.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ClientTemplate — шаблон: имя, когда создан и данные клиента без секретов.
type ClientTemplate struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Created time.Time       `json:"created"`
	Data    json.RawMessage `json:"data"` // Client (sanitized, templates.go)
}

// templateFromClient — обезличенная копия клиента для шаблона.
func templateFromClient(c *Client) *Client {
	t := &Client{
		// индивидуальные реквизиты НЕ переносим: имя, юрлицо, адрес, контакты,
		// телефон провайдера, внешний IP, доступ, «Секреты», инструкция,
		// заметки, ключ агента, сертификаты/домены, сроки, журнал работ
		Priority:  c.Priority,
		Contract:  c.Contract,
		SLA:       c.SLA,
		WorkHours: c.WorkHours,
		Tags:      c.Tags,
		Rate:      c.Rate,
		// политики и структура
		WatchServices:  c.WatchServices,
		IgnoreServices: c.IgnoreServices,
		ChecksOff:      c.ChecksOff,
		SecOff:         c.SecOff,
		SecCanaryOff:   c.SecCanaryOff,
		LanScanOff:     c.LanScanOff,
		RustDeskOff:    c.RustDeskOff,
		LanAlerts:      c.LanAlerts,
		SWBanned:       c.SWBanned,
		SWAllowed:      c.SWAllowed,
	}
	for _, h := range c.Hosts {
		hn := templateHost(h)
		if hn != nil {
			t.Hosts = append(t.Hosts, hn)
		}
	}
	for _, b := range c.Backups {
		t.Backups = append(t.Backups, templateBackup(b))
	}
	for _, m := range c.Maintenance {
		t.Maintenance = append(t.Maintenance, m)
	}
	for _, r := range c.Recurring {
		t.Recurring = append(t.Recurring, r)
	}
	return t
}

// templateHost — узел без адреса и учётных записей: структура проверок.
func templateHost(h *Host) *Host {
	if h == nil {
		return nil
	}
	hn := &Host{
		ID:            h.ID, // при применении редактор выдаёт свежие; parentID уже согласован
		Name:          h.Name,
		Kind:          h.Kind,
		Conn:          h.Conn,
		VPN:           h.VPN,
		VPNAdapter:    h.VPNAdapter,
		VPNNetwork:    h.VPNNetwork,
		ParentID:      h.ParentID,
		Ping:          h.Ping,
		TCPPorts:      h.TCPPorts,
		HTTPURL:       h.HTTPURL,
		Interval:      h.Interval,
		Timeout:       h.Timeout,
		FailThreshold: h.FailThreshold,
		Enabled:       h.Enabled,
		Critical:      h.Critical,
		Model:         h.Model,
		RDPPort:       h.RDPPort,
		SNMP:          h.SNMP,
		SNMPPort:      h.SNMPPort,
		SNMPIfs:       h.SNMPIfs,
		Cfg:           h.Cfg,
		CfgType:       h.CfgType,
		CfgPort:       h.CfgPort,
		CfgCmd:        h.CfgCmd,
		TempMax:       h.TempMax,
		Zabbix:        h.Zabbix,
		ZabbixPort:    h.ZabbixPort,
		HW:            h.HW,
		HWKind:        h.HWKind,
		HWPort:        h.HWPort,
		HWEvery:       h.HWEvery,
	}
	// адреса и креды остаются пустыми: их вписывают при применении
	return hn
}

// templateBackup — правило копий без привязки к агенту и без учётных данных
// консоли: их вписывают при применении (правило Vinchin без сервера не
// доставляется — backupTasksFor напомнит).
func templateBackup(b BackupRule) BackupRule {
	return BackupRule{
		Name:        b.Name,
		Path:        b.Path,
		Mask:        b.Mask,
		MaxAgeHours: b.MaxAgeHours,
		MinMB:       b.MinMB,
		Kind:        b.Kind,
	}
}

// apiClientTpls: GET — список шаблонов (данные без секретов, отдаём целиком:
// их применяет редактор нового клиента).
func (a *App) apiClientTpls(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := append([]*ClientTemplate(nil), a.data.ClientTemplates...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, map[string]interface{}{"tpls": out})
}

// apiClientTplSave: POST — создать шаблон из клиента {name, clientId}.
func (a *App) apiClientTplSave(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-NM-Role") == "view" { // рабочее место «только просмотр»
		writeErr(w, 403, "недостаточно прав")
		return
	}
	var in struct {
		Name     string `json:"name"`
		ClientID string `json:"clientId"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		writeErr(w, 400, "укажите название шаблона")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.findClient(in.ClientID)
	if c == nil {
		writeErr(w, 404, "клиент не найден")
		return
	}
	t := &ClientTemplate{ID: newID(), Name: in.Name, Created: time.Now()}
	data, err := json.Marshal(templateFromClient(c))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.Data = data
	a.data.ClientTemplates = append(a.data.ClientTemplates, t)
	a.logLocked("info", c.ID, "Создан шаблон клиентов: "+in.Name, fmt.Sprintf("узлов: %d, правил копий: %d", t.HostsOf(data), len(c.Backups)))
	a.requestSave()
	writeJSON(w, map[string]interface{}{"ok": true, "id": t.ID})
}

// apiClientTplDel: DELETE clienttpls/<id>.
func (a *App) apiClientTplDel(w http.ResponseWriter, r *http.Request, id string) {
	if r.Header.Get("X-NM-Role") == "view" { // рабочее место «только просмотр»
		writeErr(w, 403, "недостаточно прав")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, t := range a.data.ClientTemplates {
		if t.ID == id {
			a.data.ClientTemplates = append(a.data.ClientTemplates[:i], a.data.ClientTemplates[i+1:]...)
			a.logLocked("info", "", "Удалён шаблон клиентов: "+t.Name, "")
			a.requestSave()
			writeJSON(w, map[string]bool{"ok": true})
			return
		}
	}
	writeErr(w, 404, "шаблон не найден")
}

// HostsOf разбирает данные шаблона только ради журнала (число узлов).
func (t *ClientTemplate) HostsOf(raw json.RawMessage) int {
	var c Client
	if err := json.Unmarshal(raw, &c); err != nil {
		return 0
	}
	return len(c.Hosts)
}
