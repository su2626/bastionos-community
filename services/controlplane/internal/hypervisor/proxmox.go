// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package hypervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Proxmox VE: the VMs and containers of the cluster (or of the single
// node), with an API token (user@realm!name and its secret, PVEAuditor is
// enough). The address is the static one of the configuration (ipconfig0
// of cloud-init, net0 of a container), else the one the QEMU guest agent
// or the container reports while it runs.

type proxmoxResource struct {
	VMID     int    `json:"vmid"`
	Name     string `json:"name"`
	Node     string `json:"node"`
	Status   string `json:"status"`
	Type     string `json:"type"`
	Template int    `json:"template"`
}

func (c *client) proxmox(ctx context.Context, h http.Header, path string, out any) error {
	_, b, err := c.do(ctx, http.MethodGet, "/api2/json"+path, h, nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fail(CodeBadResponse, errors.New("not the JSON expected"))
	}
	return nil
}

func listProxmox(ctx context.Context, c *client, cfg Config) ([]Machine, error) {
	if !strings.Contains(cfg.Username, "!") || strings.ContainsAny(cfg.Username+cfg.Secret, "\r\n= ") {
		// A token ID is user@realm!name; passwords are not taken.
		return nil, fail(CodeInvalid, errors.New("not an API token ID"))
	}
	h := http.Header{}
	h.Set("Accept", "application/json")
	h.Set("Authorization", "PVEAPIToken="+cfg.Username+"="+cfg.Secret)
	var res struct {
		Data []proxmoxResource `json:"data"`
	}
	if err := c.proxmox(ctx, h, "/cluster/resources?type=vm", &res); err != nil {
		return nil, err
	}
	if len(res.Data) > MaxMachines {
		return nil, fail(CodeTooMany, nil)
	}
	cluster := proxmoxCluster(ctx, c, h)
	var out []Machine
	var guests []proxmoxResource
	for _, r := range res.Data {
		if r.Template == 1 || (r.Type != "qemu" && r.Type != "lxc") || r.VMID <= 0 || r.Node == "" {
			continue
		}
		if cluster == "" {
			// A single node: its name stands for the cluster.
			cluster = "node/" + r.Node
		}
		name := cleanName(r.Name)
		if name == "" {
			name = r.Type + "-" + strconv.Itoa(r.VMID)
		}
		m := Machine{Name: name, Power: r.Status, Platform: "linux", Host: r.Node, Type: "vm"}
		label := "VM"
		if r.Type == "lxc" {
			m.Type, label = "container", "container"
		}
		m.Description = fmt.Sprintf("Proxmox %s %d on node %s", label, r.VMID, r.Node)
		out = append(out, m)
		guests = append(guests, r)
	}
	for i, r := range guests {
		out[i].Key = "proxmox/" + cluster + "/" + r.Type + "/" + strconv.Itoa(r.VMID)
	}
	// One guest's details failing leaves it without an address; the
	// reading goes on.
	each(len(out), 4, func(i int) { proxmoxDetails(ctx, c, h, guests[i], &out[i]) })
	return out, nil
}

// proxmoxCluster is the cluster's name, empty for a single node.
func proxmoxCluster(ctx context.Context, c *client, h http.Header) string {
	var st struct {
		Data []struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if c.proxmox(ctx, h, "/cluster/status", &st) != nil {
		return ""
	}
	for _, e := range st.Data {
		if e.Type == "cluster" && e.Name != "" && !strings.ContainsFunc(e.Name, func(r rune) bool { return r < 0x21 || r == '/' }) {
			return "cluster/" + e.Name
		}
	}
	return ""
}

func proxmoxDetails(ctx context.Context, c *client, h http.Header, r proxmoxResource, m *Machine) {
	base := "/nodes/" + url.PathEscape(r.Node) + "/" + r.Type + "/" + strconv.Itoa(r.VMID)
	var conf struct {
		Data map[string]any `json:"data"`
	}
	if c.proxmox(ctx, h, base+"/config", &conf) != nil {
		return
	}
	str := func(k string) string { s, _ := conf.Data[k].(string); return s }
	m.Platform = platformOf(str("ostype"))
	if r.Type == "qemu" {
		m.Address = ipOption(str("ipconfig0"))
		agent := str("agent")
		if v, ok := conf.Data["agent"].(float64); ok && v == 1 {
			agent = "1"
		}
		if m.Address == "" && r.Status == "running" && (agent == "1" || strings.HasPrefix(agent, "1,") || strings.Contains(agent, "enabled=1")) {
			var ifs struct {
				Data struct {
					Result []struct {
						Name      string `json:"name"`
						Addresses []struct {
							IP   string `json:"ip-address"`
							Type string `json:"ip-address-type"`
						} `json:"ip-addresses"`
					} `json:"result"`
				} `json:"data"`
			}
			if c.proxmox(ctx, h, base+"/agent/network-get-interfaces", &ifs) == nil {
				m.Address = firstAddress(func(yield func(ip, family string) bool) {
					for _, i := range ifs.Data.Result {
						for _, a := range i.Addresses {
							if !yield(a.IP, a.Type) {
								return
							}
						}
					}
				})
			}
		}
		return
	}
	m.Address = ipOption(str("net0"))
	if m.Address == "" && r.Status == "running" {
		var ifs struct {
			Data []struct {
				Inet  string `json:"inet"`
				Inet6 string `json:"inet6"`
			} `json:"data"`
		}
		if c.proxmox(ctx, h, base+"/interfaces", &ifs) == nil {
			m.Address = firstAddress(func(yield func(ip, family string) bool) {
				for _, i := range ifs.Data {
					if !yield(hostAddress(i.Inet), "ipv4") || !yield(hostAddress(i.Inet6), "ipv6") {
						return
					}
				}
			})
		}
	}
}

// firstAddress is the first usable IPv4 address seen, else the first
// usable IPv6 one.
func firstAddress(seq func(yield func(ip, family string) bool)) string {
	v6 := ""
	v4 := ""
	seq(func(ip, family string) bool {
		if ip == "" || !usable(ip) {
			return true
		}
		if family == "ipv4" && strings.Contains(ip, ".") {
			v4 = ip
			return false
		}
		if v6 == "" && strings.Contains(ip, ":") {
			v6 = ip
		}
		return true
	})
	if v4 != "" {
		return v4
	}
	return v6
}

// ipOption reads ip=10.0.0.5/24 (else ip6=...) in a Proxmox option list;
// empty for dhcp, auto or none.
func ipOption(s string) string {
	v6 := ""
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimSpace(f)
		if v, ok := strings.CutPrefix(f, "ip="); ok {
			if a := hostAddress(v); a != "" && usable(a) {
				return a
			}
		}
		if v, ok := strings.CutPrefix(f, "ip6="); ok && v6 == "" {
			if a := hostAddress(v); a != "" && usable(a) {
				v6 = a
			}
		}
	}
	return v6
}
