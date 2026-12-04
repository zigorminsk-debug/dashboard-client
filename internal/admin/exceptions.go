package admin

import (
	"sort"
	"time"
)

// «Исключения и отключения» (1.0.43): one page with everything that is
// switched off or tuned away from the defaults, so the question «почему нет
// тревоги?» has one answer. The settings-wide items (ignored backups and
// services, «0 — не проверять» values, quiet hours) and the snoozed alerts
// are taken by the page from /api/state; this endpoint adds what lives in
// the clients and the agent records.

type excAgent struct {
	ID        string              `json:"id"`
	Hostname  string              `json:"hostname"`
	ClientID  string              `json:"clientId,omitempty"`
	Client    string              `json:"client,omitempty"`
	Source    string              `json:"source,omitempty"`
	ChecksOff []string            `json:"checksOff"`
	SvcOff    []string            `json:"svcOff"`
	DiskRules map[string]DiskRule `json:"diskRules"`
}

type excHost struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type excClient struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Paused         bool      `json:"paused"`
	PausedUntil    time.Time `json:"pausedUntil"`
	ChecksOff      []string  `json:"checksOff"`
	IgnoreServices string    `json:"ignoreServices,omitempty"`
	SWAllowed      string    `json:"swAllowed,omitempty"` // programs allowed despite Settings.SWBanned
	Maintenance    []string  `json:"maintenance"`
	DisabledHosts  []excHost `json:"disabledHosts"`
}

func (a *App) exceptionsJSON() map[string]interface{} {
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	agents := []excAgent{}
	for _, r := range a.agents {
		if !r.ChecksSet && len(r.SvcOff) == 0 && len(r.DiskRules) == 0 {
			continue
		}
		e := excAgent{ID: r.ID, Hostname: r.Hostname, ClientID: r.ClientID, Client: a.clientName(r.ClientID), Source: r.Source,
			ChecksOff: []string{}, SvcOff: []string{}, DiskRules: map[string]DiskRule{}}
		if r.ChecksSet {
			e.ChecksOff = append(e.ChecksOff, r.ChecksOff...)
		}
		e.SvcOff = append(e.SvcOff, r.SvcOff...)
		for k, v := range r.DiskRules {
			e.DiskRules[k] = v
		}
		if len(e.ChecksOff) == 0 && len(e.SvcOff) == 0 && len(e.DiskRules) == 0 {
			continue // «Что мониторить» saved with everything on
		}
		agents = append(agents, e)
	}
	sort.Slice(agents, func(i, j int) bool {
		if agents[i].Client != agents[j].Client {
			return agents[i].Client < agents[j].Client
		}
		return agents[i].Hostname < agents[j].Hostname
	})
	clients := []excClient{}
	for _, c := range a.sortedClients() {
		e := excClient{ID: c.ID, Name: c.Name, Paused: c.IsPaused(now), PausedUntil: c.PausedUntil,
			ChecksOff: append([]string{}, c.ChecksOff...), IgnoreServices: c.IgnoreServices, SWAllowed: c.SWAllowed,
			Maintenance: []string{}, DisabledHosts: []excHost{}}
		for _, w := range c.Maintenance {
			e.Maintenance = append(e.Maintenance, describeWindow(w))
		}
		for _, h := range c.Hosts {
			if !h.Enabled {
				e.DisabledHosts = append(e.DisabledHosts, excHost{h.ID, h.Name})
			}
		}
		if !e.Paused && len(e.ChecksOff) == 0 && e.IgnoreServices == "" && e.SWAllowed == "" && len(e.Maintenance) == 0 && len(e.DisabledHosts) == 0 {
			continue
		}
		clients = append(clients, e)
	}
	return map[string]interface{}{"agents": agents, "clients": clients}
}
