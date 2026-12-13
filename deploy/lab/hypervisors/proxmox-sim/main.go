// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Command proxmox-sim answers the few Proxmox VE API calls the import of
// hypervisor machines makes (ADR-0121), for the test lab only: a cluster
// "lab" of two nodes with VMs (static address, guest agent, DHCP without
// agent, Windows, an appliance), containers and a template. It serves HTTPS
// with a self-signed certificate made at start and accepts one API token.
//
// Environment: PVE_SIM_LISTEN (default :8006), PVE_SIM_TOKEN (default
// bastionos@pve!import=lab-secret, as user@realm!name=secret),
// PVE_SIM_GUESTS (default 12: how many extra Debian VMs to add, for
// volume).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type guest struct {
	VMID     int    `json:"vmid"`
	Name     string `json:"name"`
	Node     string `json:"node"`
	Status   string `json:"status"`
	Type     string `json:"type"`
	Template int    `json:"template"`
	config   map[string]any
	agentIPs []string // what the guest agent or the container reports
}

func guests(extra int) []guest {
	g := []guest{
		{VMID: 100, Name: "web-01", Node: "pve1", Status: "running", Type: "qemu", config: map[string]any{"ostype": "l26", "ipconfig0": "ip=192.168.50.10/24,gw=192.168.50.1"}},
		{VMID: 101, Name: "db-01", Node: "pve1", Status: "running", Type: "qemu", config: map[string]any{"ostype": "l26", "agent": "1"}, agentIPs: []string{"127.0.0.1", "fe80::1", "192.168.50.11"}},
		{VMID: 102, Name: "ad-01", Node: "pve2", Status: "running", Type: "qemu", config: map[string]any{"ostype": "win11", "agent": "enabled=1"}, agentIPs: []string{"192.168.50.12"}},
		{VMID: 103, Name: "fw-01", Node: "pve2", Status: "running", Type: "qemu", config: map[string]any{"ostype": "other", "ipconfig0": "ip=192.168.50.1/24"}},
		{VMID: 104, Name: "appliance-01", Node: "pve2", Status: "running", Type: "qemu", config: map[string]any{"ostype": "other", "agent": "1"}, agentIPs: []string{"192.168.50.14"}},
		{VMID: 105, Name: "dhcp-no-agent", Node: "pve1", Status: "running", Type: "qemu", config: map[string]any{"ostype": "l26", "ipconfig0": "ip=dhcp"}},
		{VMID: 106, Name: "stopped-vm", Node: "pve1", Status: "stopped", Type: "qemu", config: map[string]any{"ostype": "l26", "agent": "1"}},
		{VMID: 200, Name: "dns-01", Node: "pve1", Status: "running", Type: "lxc", config: map[string]any{"ostype": "debian", "net0": "name=eth0,bridge=vmbr0,ip=192.168.50.53/24"}},
		{VMID: 201, Name: "proxy-01", Node: "pve2", Status: "running", Type: "lxc", config: map[string]any{"ostype": "alpine", "net0": "name=eth0,bridge=vmbr0,ip=dhcp"}, agentIPs: []string{"192.168.50.80"}},
		{VMID: 900, Name: "tpl-debian-13", Node: "pve1", Status: "stopped", Type: "qemu", Template: 1, config: map[string]any{"ostype": "l26"}},
	}
	for i := range extra {
		id := 300 + i
		g = append(g, guest{VMID: id, Name: fmt.Sprintf("app-%02d", i+1), Node: []string{"pve1", "pve2"}[i%2], Status: "running", Type: "qemu",
			config: map[string]any{"ostype": "l26", "ipconfig0": fmt.Sprintf("ip=192.168.51.%d/24", 10+i%240)}})
	}
	return g
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	listen := env("PVE_SIM_LISTEN", ":8006")
	token := env("PVE_SIM_TOKEN", "bastionos@pve!import=lab-secret")
	extra, err := strconv.Atoi(env("PVE_SIM_GUESTS", "12"))
	if err != nil || extra < 0 || extra > 6000 {
		log.Fatal("PVE_SIM_GUESTS: a number from 0 to 6000")
	}
	all := guests(extra)
	byPath := map[string]*guest{}
	for i := range all {
		g := &all[i]
		byPath[fmt.Sprintf("/api2/json/nodes/%s/%s/%d", g.Node, g.Type, g.VMID)] = g
	}
	write := func(w http.ResponseWriter, data any) {
		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s", r.Method, r.URL.Path)
		if r.Header.Get("Authorization") != "PVEAPIToken="+token {
			http.Error(w, "authentication failure", http.StatusUnauthorized)
			return
		}
		p := r.URL.Path
		switch {
		case p == "/api2/json/cluster/resources":
			list := make([]any, 0, len(all)+2)
			for _, g := range all {
				list = append(list, g)
			}
			list = append(list, map[string]any{"id": "node/pve1", "type": "node", "node": "pve1"}, map[string]any{"id": "storage/pve1/local", "type": "storage", "node": "pve1"})
			write(w, list)
			return
		case p == "/api2/json/cluster/status":
			write(w, []any{map[string]any{"type": "cluster", "name": "lab", "nodes": 2}, map[string]any{"type": "node", "name": "pve1"}, map[string]any{"type": "node", "name": "pve2"}})
			return
		}
		for prefix, g := range byPath {
			rest, ok := strings.CutPrefix(p, prefix)
			if !ok {
				continue
			}
			switch {
			case rest == "/config":
				write(w, g.config)
			case rest == "/agent/network-get-interfaces" && g.Type == "qemu" && g.Status == "running" && g.config["agent"] != nil:
				var addrs []any
				for _, ip := range g.agentIPs {
					family := "ipv4"
					if strings.Contains(ip, ":") {
						family = "ipv6"
					}
					addrs = append(addrs, map[string]any{"ip-address": ip, "ip-address-type": family, "prefix": 24})
				}
				write(w, map[string]any{"result": []any{map[string]any{"name": "eth0", "ip-addresses": addrs}}})
			case rest == "/interfaces" && g.Type == "lxc" && g.Status == "running":
				list := []any{map[string]any{"name": "lo", "inet": "127.0.0.1/8"}}
				for _, ip := range g.agentIPs {
					list = append(list, map[string]any{"name": "eth0", "inet": ip + "/24"})
				}
				write(w, list)
			default:
				http.Error(w, "not found", http.StatusInternalServerError)
			}
			return
		}
		http.Error(w, "not found", http.StatusNotImplemented)
	})
	cert := selfSigned()
	sum := sha256.Sum256(cert.Certificate[0])
	log.Printf("proxmox-sim on %s, %d guests, token %s", listen, len(all), token[:strings.Index(token, "=")])
	log.Printf("certificate SHA-256: %X", sum)
	srv := &http.Server{Addr: listen, Handler: h, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// selfSigned is a certificate like the one a fresh Proxmox VE node has:
// signed by no authority the bastion knows.
func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	host, _ := os.Hostname()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "pve1.lab", OrganizationalUnit: []string{"PVE Cluster Node"}, Organization: []string{"Proxmox Virtual Environment"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		DNSNames:     []string{"pve1.lab", "proxmox-sim", host, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
