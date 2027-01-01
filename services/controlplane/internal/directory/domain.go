// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// domain reads the names of the Active Directory domain, in lower case:
// what users type after "@" or before "\\" at sign-in. Empty when they
// cannot be read: only those forms of the name are then unknown.
func (s *ldapSource) domain(ctx context.Context) (dns, netbios string) {
	one := func(base string, scope int, filter string, attrs ...string) *ldap.Entry {
		res, err := s.conn.Search(ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 2,
			int(loginTimeout.Seconds()), false, filter, attrs, nil))
		if err != nil || len(res.Entries) != 1 {
			return nil
		}
		return res.Entries[0]
	}
	if ctx.Err() != nil {
		return "", ""
	}
	root := one("", ldap.ScopeBaseObject, "(objectClass=*)", "defaultNamingContext", "configurationNamingContext")
	if root == nil {
		return "", ""
	}
	base := root.GetEqualFoldAttributeValue("defaultNamingContext")
	if dns = domainOf(base); dns == "" {
		return "", ""
	}
	ref := one("CN=Partitions,"+root.GetEqualFoldAttributeValue("configurationNamingContext"), ldap.ScopeSingleLevel,
		"(&(objectClass=crossRef)(nCName="+ldap.EscapeFilter(base)+"))", "nETBIOSName")
	if ref != nil {
		netbios = strings.ToLower(ref.GetEqualFoldAttributeValue("nETBIOSName"))
	}
	if len(netbios) > 64 {
		netbios = ""
	}
	return dns, netbios
}

// domainOf turns DC=corp,DC=example into corp.example.
func domainOf(dn string) string {
	p, err := ldap.ParseDN(dn)
	if err != nil {
		return ""
	}
	var labels []string
	for _, rdn := range p.RDNs {
		if len(rdn.Attributes) != 1 || !strings.EqualFold(rdn.Attributes[0].Type, "dc") {
			return ""
		}
		labels = append(labels, strings.ToLower(rdn.Attributes[0].Value))
	}
	d := strings.Join(labels, ".")
	if len(d) > 255 {
		return ""
	}
	return d
}

// Hosts maps the lower-case names of directory servers to their addresses,
// for a domain controller that no DNS the control plane uses knows. The
// certificate is still checked against the name.
type Hosts map[string]netip.Addr

// ParseHosts reads "name=address" entries.
func ParseHosts(list []string) (Hosts, error) {
	h := Hosts{}
	for _, e := range list {
		name, addr, ok := strings.Cut(e, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		ip, err := netip.ParseAddr(strings.TrimSpace(addr))
		if !ok || err != nil || ip.Zone() != "" || !validHostname(name) {
			return nil, fmt.Errorf("%q is not name=address", e)
		}
		if _, twice := h[name]; twice {
			return nil, fmt.Errorf("%s is given twice", name)
		}
		h[name] = ip.Unmap()
	}
	return h, nil
}

// located returns d with the addresses set for its servers.
func (s *Store) located(d Directory) Directory {
	d.hosts = s.Hosts
	return d
}

// dialURL returns server with its name replaced by the address set for it.
func (d Directory) dialURL(server string) string {
	u, err := url.Parse(server)
	if err != nil {
		return server
	}
	ip, ok := d.hosts[strings.ToLower(u.Hostname())]
	if !ok {
		return server
	}
	host := ip.String()
	if port := u.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	} else if ip.Is6() {
		host = "[" + host + "]"
	}
	u.Host = host
	return u.String()
}
