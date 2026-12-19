// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxyproto

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func header(cmd, family byte, addrs []byte) []byte {
	b := append([]byte{}, signature...)
	b = append(b, 0x20|cmd, family, 0, 0)
	binary.BigEndian.PutUint16(b[14:], uint16(len(addrs)))
	return append(b, addrs...)
}

func v4(src string, sport uint16) []byte {
	a := netip.MustParseAddr(src).As4()
	b := append(a[:], 10, 0, 0, 1)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, sport), 443)
}

func TestHeader(t *testing.T) {
	addr, err := Header(bytes.NewReader(header(1, 0x11, v4("203.0.113.7", 5000))))
	if err != nil || addr.String() != "203.0.113.7:5000" {
		t.Fatalf("IPv4: %v %v", addr, err)
	}
	a6 := netip.MustParseAddr("2001:db8::9").As16()
	b6 := append(append(a6[:], make([]byte, 16)...), 0x13, 0x88, 0, 22)
	if addr, err = Header(bytes.NewReader(header(1, 0x21, b6))); err != nil || addr.String() != "[2001:db8::9]:5000" {
		t.Fatalf("IPv6: %v %v", addr, err)
	}
	if addr, err = Header(bytes.NewReader(header(0, 0, nil))); err != nil || addr != nil {
		t.Fatalf("LOCAL: %v %v", addr, err)
	}
	for name, in := range map[string][]byte{
		"version 1": []byte("PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n"),
		"short":     header(1, 0x11, []byte{1, 2, 3}),
		"command":   header(7, 0x11, v4("203.0.113.7", 1)),
		"truncated": header(1, 0x11, v4("203.0.113.7", 1))[:20],
	} {
		if _, err := Header(bytes.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseFrom(t *testing.T) {
	p, err := ParseFrom("10.0.0.11, 10.0.0.12 192.168.0.0/24")
	if err != nil || len(p) != 3 || p[2].String() != "192.168.0.0/24" {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := ParseFrom("10.0.0.11,nope"); err == nil {
		t.Fatal("bad entry accepted")
	}
	if p, _ := ParseFrom(""); len(p) != 0 {
		t.Fatal("empty is none")
	}
}

func listen(t *testing.T, from string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ParseFrom(from)
	l := Listener(ln, p, 300*time.Millisecond, nil)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func dial(t *testing.T, l net.Listener, first []byte) {
	t.Helper()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if first != nil {
		_, _ = c.Write(first)
	}
}

func TestListenerTrusted(t *testing.T) {
	l := listen(t, "127.0.0.1")
	dial(t, l, append(header(1, 0x11, v4("198.51.100.4", 4242)), "SSH-2.0-x\r\n"...))
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if c.RemoteAddr().String() != "198.51.100.4:4242" {
		t.Fatalf("remote %s", c.RemoteAddr())
	}
	got := make([]byte, 11)
	if _, err := c.Read(got); err != nil || string(got) != "SSH-2.0-x\r\n" {
		t.Fatalf("payload %q %v", got, err)
	}
	if _, ok := c.RemoteAddr().(*net.TCPAddr); !ok {
		t.Fatal("remote is not a TCP address")
	}
}

func TestListenerTrustedWithoutHeaderIsClosed(t *testing.T) {
	l := listen(t, "127.0.0.1")
	dial(t, l, []byte("SSH-2.0-x\r\n")) // no header
	dial(t, l, nil)                     // silent: times out
	dial(t, l, header(1, 0x11, v4("198.51.100.5", 1)))
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	// Only the one with a header comes out, though it was dialled last.
	if c.RemoteAddr().String() != "198.51.100.5:1" {
		t.Fatalf("remote %s", c.RemoteAddr())
	}
}

func TestListenerUntrustedIsServedAsItIs(t *testing.T) {
	l := listen(t, "10.9.9.9")
	h := header(1, 0x11, v4("198.51.100.4", 4242))
	dial(t, l, h)
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if c.RemoteAddr().String() == "198.51.100.4:4242" {
		t.Fatal("a header from an unlisted address was trusted")
	}
	got := make([]byte, len(h))
	if _, err := c.Read(got); err != nil || !bytes.Equal(got, h) {
		t.Fatalf("payload not passed as it is: %v", err)
	}
}

func TestListenerNoneIsUnchanged(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	if Listener(ln, nil, time.Second, nil) != ln {
		t.Fatal("wrapped without addresses")
	}
}

func TestListenerClose(t *testing.T) {
	l := listen(t, "127.0.0.1")
	_ = l.Close()
	if _, err := l.Accept(); err == nil {
		t.Fatal("accept after close")
	}
}
