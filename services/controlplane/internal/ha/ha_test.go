// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package ha

import "testing"

func TestVIPValidate(t *testing.T) {
	hosts := func(addrs ...string) []VIPHost {
		var out []VIPHost
		for i, a := range addrs {
			out = append(out, VIPHost{Node: string(rune('a' + i)), Interface: "eth0", Address: a})
		}
		return out
	}
	for _, c := range []struct {
		name string
		v    VIP
		ok   bool
	}{
		{"two hosts", VIP{Address: "192.0.2.10/24", RouterID: 51, Hosts: hosts("192.0.2.11", "192.0.2.12")}, true},
		{"one host", VIP{Address: "10.1.2.3/16", RouterID: 1, Hosts: hosts("10.1.9.9")}, true},
		{"network address", VIP{Address: "192.0.2.0/24", RouterID: 51, Hosts: hosts("192.0.2.11")}, false},
		{"broadcast", VIP{Address: "192.0.2.255/24", RouterID: 51, Hosts: hosts("192.0.2.11")}, false},
		{"limited broadcast", VIP{Address: "255.255.255.255/8", RouterID: 51, Hosts: hosts("255.0.0.1")}, false},
		{"loopback", VIP{Address: "127.0.0.2/8", RouterID: 51, Hosts: hosts("127.0.0.3")}, false},
		{"link-local", VIP{Address: "169.254.1.1/16", RouterID: 51, Hosts: hosts("169.254.1.2")}, false},
		{"multicast", VIP{Address: "224.0.0.18/8", RouterID: 51, Hosts: hosts("224.0.0.19")}, false},
		{"reserved", VIP{Address: "240.0.0.1/8", RouterID: 51, Hosts: hosts("240.0.0.2")}, false},
		{"this network", VIP{Address: "0.0.0.1/8", RouterID: 51, Hosts: hosts("0.0.0.2")}, false},
		{"host outside", VIP{Address: "192.0.2.10/24", RouterID: 51, Hosts: hosts("192.0.2.11", "198.51.100.12")}, false},
		{"host prefix", VIP{Address: "192.0.2.10/32", RouterID: 51, Hosts: hosts("192.0.2.11")}, false},
		{"too wide", VIP{Address: "10.0.0.10/7", RouterID: 51, Hosts: hosts("10.0.0.11")}, false},
		{"host is the VIP", VIP{Address: "192.0.2.10/24", RouterID: 51, Hosts: hosts("192.0.2.10")}, false},
		{"router id", VIP{Address: "192.0.2.10/24", RouterID: 0, Hosts: hosts("192.0.2.11")}, false},
	} {
		if err := c.v.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: Validate() = %v, want ok %v", c.name, err, c.ok)
		}
	}
}
