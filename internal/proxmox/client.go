// Package proxmox provides a read-only Proxmox VE inventory and health collector.
// It deliberately exposes no mutation methods: monitoring credentials should be
// assigned a least-privilege PVEAuditor role.
package proxmox

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	BaseURL string
	TokenID string // user@realm!tokenid
	Secret  string
	HTTP    *http.Client
}

type Envelope[T any] struct {
	Data T `json:"data"`
}
type Version struct {
	Version string `json:"version"`
	Release string `json:"release"`
	RepoID  string `json:"repoid"`
}
type Node struct {
	Node   string  `json:"node"`
	Status string  `json:"status"`
	CPU    float64 `json:"cpu"`
	MaxCPU int     `json:"maxcpu"`
	Mem    uint64  `json:"mem"`
	MaxMem uint64  `json:"maxmem"`
	Uptime int64   `json:"uptime"`
}
type Resource struct {
	ID      string  `json:"id"`
	Type    string  `json:"type"`
	Node    string  `json:"node"`
	VMID    int     `json:"vmid"`
	Name    string  `json:"name"`
	Status  string  `json:"status"`
	CPU     float64 `json:"cpu"`
	MaxCPU  int     `json:"maxcpu"`
	Mem     uint64  `json:"mem"`
	MaxMem  uint64  `json:"maxmem"`
	Disk    uint64  `json:"disk"`
	MaxDisk uint64  `json:"maxdisk"`
	Uptime  int64   `json:"uptime"`
	Storage string  `json:"storage"`
	PlugIn  string  `json:"plugintype"`
}
type Storage struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Used    uint64 `json:"used"`
	Total   uint64 `json:"total"`
	Active  int    `json:"active"`
	Enabled int    `json:"enabled"`
	Shared  int    `json:"shared"`
}
type ClusterStatus struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Quorate int    `json:"quorate"`
	Nodes   int    `json:"nodes"`
	NodeID  int    `json:"nodeid"`
	Local   int    `json:"local"`
	Online  int    `json:"online"`
}
type Task struct {
	UPID      string `json:"upid"`
	Node      string `json:"node"`
	Type      string `json:"type"`
	ID        string `json:"id"`
	User      string `json:"user"`
	Status    string `json:"status"`
	StartTime int64  `json:"starttime"`
	EndTime   int64  `json:"endtime"`
}
type Snapshot struct {
	CollectedAt time.Time            `json:"collectedAt"`
	Version     Version              `json:"version"`
	Cluster     []ClusterStatus      `json:"cluster,omitempty"`
	Nodes       []Node               `json:"nodes,omitempty"`
	Resources   []Resource           `json:"resources,omitempty"`
	Storages    map[string][]Storage `json:"storages,omitempty"`
	Tasks       map[string][]Task    `json:"tasks,omitempty"`
	Ceph        json.RawMessage      `json:"ceph,omitempty"`
	Warnings    []string             `json:"warnings,omitempty"`
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext:     (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	}}
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" || c.TokenID == "" || c.Secret == "" {
		return fmt.Errorf("Proxmox URL and API token are required")
	}
	u, err := url.Parse(base + "/api2/json" + path)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+c.TokenID+"="+c.Secret)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Proxmox API %s: HTTP %d", path, resp.StatusCode)
	}
	var env Envelope[json.RawMessage]
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return fmt.Errorf("Proxmox API %s returned empty data", path)
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("decode data %s: %w", path, err)
	}
	return nil
}

// Collect reads cluster health, node/resource inventory, storage and recent tasks.
// Optional per-node endpoints degrade to warnings; version, cluster resources and
// node inventory are required for a useful snapshot. No API write is ever issued.
func (c *Client) Collect(ctx context.Context) (*Snapshot, error) {
	s := &Snapshot{CollectedAt: time.Now().UTC(), Storages: map[string][]Storage{}, Tasks: map[string][]Task{}}
	if err := c.get(ctx, "/version", &s.Version); err != nil {
		return nil, err
	}
	if err := c.get(ctx, "/cluster/status", &s.Cluster); err != nil {
		s.Warnings = append(s.Warnings, "cluster status: "+err.Error())
	}
	if err := c.get(ctx, "/nodes", &s.Nodes); err != nil {
		return nil, err
	}
	if err := c.get(ctx, "/cluster/resources", &s.Resources); err != nil {
		return nil, err
	}
	for _, n := range s.Nodes {
		node := url.PathEscape(n.Node)
		var status json.RawMessage
		if err := c.get(ctx, "/nodes/"+node+"/status", &status); err != nil {
			s.Warnings = append(s.Warnings, "node "+n.Node+" status: "+err.Error())
		}
		var stores []Storage
		if err := c.get(ctx, "/nodes/"+node+"/storage", &stores); err != nil {
			s.Warnings = append(s.Warnings, "node "+n.Node+" storage: "+err.Error())
		} else {
			s.Storages[n.Node] = stores
		}
		var tasks []Task
		if err := c.get(ctx, "/nodes/"+node+"/tasks?limit=50", &tasks); err != nil {
			s.Warnings = append(s.Warnings, "node "+n.Node+" tasks: "+err.Error())
		} else {
			s.Tasks[n.Node] = tasks
		}
	}
	// Ceph is optional and may not be installed or exposed by the assigned role.
	if err := c.get(ctx, "/cluster/ceph/status", &s.Ceph); err != nil {
		s.Warnings = append(s.Warnings, "Ceph: "+err.Error())
	}
	return s, nil
}
