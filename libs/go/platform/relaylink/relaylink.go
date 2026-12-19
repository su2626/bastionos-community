// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package relaylink holds what an access relay and the relay entry of the
// central BastionOS agree on (ADR-0043).
//
// The entry dials the relay and the two speak SSH: the relay is the
// server, with a host key the central BastionOS pins, and the entry is the
// client, with a key the relay pins. The relay then opens one channel per
// user connection, Web, SSH or Connector, whose extra data is an Origin. The entry
// opens no channel, and sends no request besides KeepAlive.
package relaylink

import (
	"net/netip"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	// User is the SSH user the entry signs in as. The entry is identified
	// by its key: the name carries nothing more.
	User = "bastionos-entry"
	// Web is the channel of a user's HTTPS connection: TLS, which the
	// entry ends.
	Web = "web@bastion-os.com"
	// SSH is the channel of a user's SSH connection, which the central
	// SSH gateway ends.
	SSH = "ssh@bastion-os.com"
	// Connector is the channel of a site gateway's link (ADR-0042) that
	// reached the relay's HTTPS port asking for ConnectorALPN: TLS, which
	// the entry ends before passing the link to the SSH gateway
	// (ADR-0142).
	Connector = "connector@bastion-os.com"
	// ConnectorALPN is the application protocol a site gateway's link
	// asks for in its TLS handshake (ADR-0134). The relay reads it in the
	// ClientHello, which is sent in clear, and reads nothing else.
	ConnectorALPN = "bastionos-connector/1"
	// KeepAlive is the global request the entry sends on an idle link.
	KeepAlive = "keepalive@bastion-os.com"
)

// Origin is the extra data of a channel: where the user connected from,
// as the relay saw it.
type Origin struct {
	// Address is the user's IP address.
	Address string
}

// Marshal returns o as the extra data of a channel.
func (o Origin) Marshal() []byte { return ssh.Marshal(o) }

// ParseOrigin reads the extra data of a channel. An address that is not
// an IP address, or that has a zone, is refused: it goes into audit
// records.
func ParseOrigin(data []byte) (Origin, bool) {
	var o Origin
	if err := ssh.Unmarshal(data, &o); err != nil {
		return Origin{}, false
	}
	a, ok := parseAddress(o.Address)
	if !ok {
		return Origin{}, false
	}
	return Origin{Address: a}, true
}

// parseAddress reads a user's address as a relay reports it. A zone
// ("fe80::1%eth0") is free text of the relay's: it is refused, since the
// address goes into X-Forwarded-For and audit records.
func parseAddress(s string) (string, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}

// Authorized reports whether key is one of allowed, compared as wire
// encodings.
func Authorized(allowed []ssh.PublicKey, key ssh.PublicKey) bool {
	wire := string(key.Marshal())
	ok := false
	for _, a := range allowed {
		if string(a.Marshal()) == wire {
			ok = true
		}
	}
	return ok
}

// EntryHeader is the HTTP header the entry sets on a request that came
// through a relay, with the relay's ID. It only restricts what the request
// may do; the entry removes any copy a user sent.
const EntryHeader = "X-Bastion-Entry"

// Hello starts the line the entry sends to the SSH gateway's entry
// listener before a user's SSH bytes: the relay's ID, then the user's
// address.
const Hello = "BASTION-ENTRY/1 "

// HelloLine returns that line, its end included.
func HelloLine(relayID, address string) string {
	return Hello + relayID + " " + address + "\n"
}

// ParseHello reads that line (without its end). The address must be an
// IP address without a zone, and the ID letters, digits and hyphens, 64
// at most.
func ParseHello(line string) (relayID, address string, ok bool) {
	rest, found := strings.CutPrefix(line, Hello)
	if !found {
		return "", "", false
	}
	relayID, address, found = strings.Cut(rest, " ")
	if !found || relayID == "" || len(relayID) > 64 {
		return "", "", false
	}
	for _, c := range []byte(relayID) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
		default:
			return "", "", false
		}
	}
	a, ok := parseAddress(address)
	if !ok {
		return "", "", false
	}
	return relayID, a, true
}
