// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// The RDP server's certificate (ADR-0083). guacd reaches the target
// through a loopback forward, so FreeRDP cannot check the certificate
// against the target's name. The gateway therefore opens a connection of
// its own first: X.224 negotiation, then the TLS handshake, and takes the
// SHA-256 fingerprint of the certificate. The control plane trusts it on
// first use and requires it afterwards, and guacd is given that one
// fingerprint (cert-fingerprints) for its own connection, with the
// security the target selected: a target that changes certificate, or a
// man in the middle of guacd's connection, is refused.

// RDP negotiation (MS-RDPBCGR 2.2.1.1 and 2.2.1.2).
const (
	rdpProtocolSSL      = 0x1
	rdpProtocolHybrid   = 0x2
	rdpProtocolHybridEx = 0x8
	rdpNegReq           = 0x01
	rdpNegRsp           = 0x02
	rdpNegFailure       = 0x03
)

var (
	// errRDPNoTLS: the target offers only standard RDP security, which has
	// no certificate to verify.
	errRDPNoTLS = errors.New("the RDP server does not offer TLS")
	// errRDPCertificate: the target presented another certificate than
	// the one trusted.
	errRDPCertificate = errors.New("RDP certificate not trusted")
)

// rdpProbe is what the gateway learned of an RDP target.
type rdpProbe struct {
	// Fingerprint is the SHA-256 of the certificate, as FreeRDP writes it:
	// lowercase hex pairs separated by colons.
	Fingerprint string
	// Security is guacd's security mode for what the target selected:
	// "nla" for CredSSP, "tls" for TLS alone.
	Security string
	// Chain is the certificates the server sent, its own first (DER, at
	// most maxRDPChain), for a check against authorities (ADR-0135).
	Chain [][]byte
}

// maxRDPChain bounds the certificates sent to the control plane.
const maxRDPChain = 8

// probeRDP negotiates with an RDP server on c and returns its certificate.
// The caller owns c; it is closed when timeout passes or ctx ends first,
// since a channel through a jump host has no deadlines.
func probeRDP(ctx context.Context, c net.Conn, timeout time.Duration) (rdpProbe, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(d) // where supported; the close above bounds the rest
	}
	defer func() { _ = c.SetDeadline(time.Time{}) }()

	// TPKT, X.224 Connection Request, RDP_NEG_REQ asking for TLS, CredSSP
	// and CredSSP with Early User Authorization.
	req := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0,
		rdpNegReq, 0x00, 0x08, 0x00, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(req[15:], rdpProtocolSSL|rdpProtocolHybrid|rdpProtocolHybridEx)
	if _, err := c.Write(req); err != nil {
		return rdpProbe{}, fmt.Errorf("rdp negotiation: %w", err)
	}
	var tpkt [4]byte
	if _, err := io.ReadFull(c, tpkt[:]); err != nil {
		return rdpProbe{}, fmt.Errorf("rdp negotiation: %w", err)
	}
	n := int(binary.BigEndian.Uint16(tpkt[2:]))
	if tpkt[0] != 0x03 || n < 11 || n > 64 {
		return rdpProbe{}, fmt.Errorf("rdp negotiation: not an RDP server")
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(c, body); err != nil {
		return rdpProbe{}, fmt.Errorf("rdp negotiation: %w", err)
	}
	// X.224 Connection Confirm: length, 0xD0, references and class, then
	// the negotiation response.
	if body[1]&0xf0 != 0xd0 {
		return rdpProbe{}, fmt.Errorf("rdp negotiation: not a connection confirm")
	}
	neg := body[7:]
	if len(neg) < 8 {
		return rdpProbe{}, errRDPNoTLS // an old server: standard RDP security only
	}
	switch neg[0] {
	case rdpNegRsp:
	case rdpNegFailure:
		return rdpProbe{}, fmt.Errorf("%w (negotiation failure %d)", errRDPNoTLS, binary.LittleEndian.Uint32(neg[4:]))
	default:
		return rdpProbe{}, fmt.Errorf("rdp negotiation: unexpected response type %d", neg[0])
	}
	p := rdpProbe{}
	switch selected := binary.LittleEndian.Uint32(neg[4:]); selected {
	case rdpProtocolSSL:
		p.Security = "tls"
	case rdpProtocolHybrid, rdpProtocolHybridEx:
		p.Security = "nla"
	case 0:
		return rdpProbe{}, errRDPNoTLS
	default:
		return rdpProbe{}, fmt.Errorf("rdp negotiation: unexpected protocol %#x", selected)
	}
	// Only the certificate is wanted: it is checked against the trusted
	// fingerprint, not a CA, so the handshake itself does not verify.
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // pinned by fingerprint below
	if err := tc.HandshakeContext(ctx); err != nil {
		return rdpProbe{}, fmt.Errorf("rdp tls: %w", err)
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return rdpProbe{}, fmt.Errorf("rdp tls: no certificate")
	}
	p.Fingerprint = certFingerprint(certs[0].Raw)
	// Within what the control plane reads of a request (64 KiB of JSON,
	// the chain in base64).
	total := 0
	for _, c := range certs[:min(len(certs), maxRDPChain)] {
		if total += len(c.Raw); total > 40<<10 {
			break
		}
		p.Chain = append(p.Chain, c.Raw)
	}
	return p, nil
}

// certFingerprint is the SHA-256 of a DER certificate, in FreeRDP's form.
func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := hex.EncodeToString(sum[:])
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}
