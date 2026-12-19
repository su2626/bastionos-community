// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package proxyproto reads the PROXY protocol (version 2) that a load
// balancer in front of the gateways sends (ADR-0147), so that the client's
// address, not the load balancer's, reaches the access rules, the limits
// per source and the audit.
//
// Only connections from the listed addresses are read: they must open
// with a version 2 header, or they are closed. Any other connection is
// served as it is. A header is never trusted from anyone else, so that a
// client cannot name an address of its choice.
package proxyproto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// signature opens every version 2 header.
var signature = []byte("\r\n\r\n\x00\r\nQUIT\n")

// maxLength bounds the addresses and TLVs after the fixed part.
const maxLength = 1024

// ParseFrom reads a list of addresses and networks separated by commas or
// spaces ("10.0.0.11,10.0.0.12", "10.0.0.0/24"). Empty: none.
func ParseFrom(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if strings.Contains(f, "/") {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, fmt.Errorf("%q: not an address or a network", f)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("%q: not an address or a network", f)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// Header reads one version 2 header from r: the client's address, or nil
// for a LOCAL command or an address family other than TCP over IPv4 or
// IPv6 (the connection then keeps its own address).
func Header(r io.Reader) (*net.TCPAddr, error) {
	var fixed [16]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return nil, fmt.Errorf("PROXY header: %w", err)
	}
	if !bytes.Equal(fixed[:12], signature) {
		return nil, errors.New("PROXY header: version 2 signature missing")
	}
	if fixed[12]>>4 != 2 {
		return nil, errors.New("PROXY header: not version 2")
	}
	cmd, family := fixed[12]&0x0f, fixed[13]
	n := int(binary.BigEndian.Uint16(fixed[14:16]))
	if n > maxLength {
		return nil, errors.New("PROXY header: too long")
	}
	rest := make([]byte, n)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, fmt.Errorf("PROXY header: %w", err)
	}
	switch cmd {
	case 0: // LOCAL: the load balancer's own connection (a check).
		return nil, nil
	case 1:
	default:
		return nil, errors.New("PROXY header: unknown command")
	}
	switch family {
	case 0x11: // TCP over IPv4
		if n < 12 {
			return nil, errors.New("PROXY header: short IPv4 addresses")
		}
		ip := netip.AddrFrom4([4]byte(rest[0:4]))
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, binary.BigEndian.Uint16(rest[8:10]))), nil
	case 0x21: // TCP over IPv6
		if n < 36 {
			return nil, errors.New("PROXY header: short IPv6 addresses")
		}
		ip := netip.AddrFrom16([16]byte(rest[0:16])).Unmap()
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, binary.BigEndian.Uint16(rest[32:34]))), nil
	default:
		return nil, nil
	}
}

// Listener reads the header of the connections from the addresses in
// from; with from empty it returns ln as it is. A header is read within
// timeout, apart from Accept, so that a slow peer delays no other client.
// failed, when set, is told of each connection closed for a missing or
// malformed header.
func Listener(ln net.Listener, from []netip.Prefix, timeout time.Duration, failed func(remote string, err error)) net.Listener {
	if len(from) == 0 {
		return ln
	}
	l := &listener{Listener: ln, from: from, timeout: timeout, failed: failed,
		ready: make(chan accepted), done: make(chan struct{})}
	go l.loop()
	return l
}

type accepted struct {
	c   net.Conn
	err error
}

type listener struct {
	net.Listener
	from    []netip.Prefix
	timeout time.Duration
	failed  func(string, error)
	ready   chan accepted
	done    chan struct{}
	once    sync.Once
}

func (l *listener) trusted(a net.Addr) bool {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return false
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	for _, p := range l.from {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (l *listener) loop() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.ready <- accepted{err: err}:
			case <-l.done:
				return
			}
			if ne, ok := err.(interface{ Temporary() bool }); ok && ne.Temporary() {
				continue
			}
			return
		}
		if !l.trusted(c.RemoteAddr()) {
			l.hand(c)
			continue
		}
		go l.read(c)
	}
}

func (l *listener) hand(c net.Conn) {
	select {
	case l.ready <- accepted{c: c}:
	case <-l.done:
		_ = c.Close()
	}
}

func (l *listener) read(c net.Conn) {
	_ = c.SetReadDeadline(time.Now().Add(l.timeout))
	addr, err := Header(c)
	if err == nil {
		err = c.SetReadDeadline(time.Time{})
	}
	if err != nil {
		if l.failed != nil {
			l.failed(c.RemoteAddr().String(), err)
		}
		_ = c.Close()
		return
	}
	if addr != nil {
		c = &conn{Conn: c, remote: addr}
	}
	l.hand(c)
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case a := <-l.ready:
		return a.c, a.err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// conn is a connection with the client's address the header gave.
type conn struct {
	net.Conn
	remote *net.TCPAddr
}

func (c *conn) RemoteAddr() net.Addr { return c.remote }
