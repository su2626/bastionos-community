// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package rdpsrv_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"image"
	"image/color"
	"io"
	"math/big"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpsrv"
	"github.com/su2626/bastionos/services/ssh-gateway/internal/rdpsrv/rdptest"
)

func serverTLS(t *testing.T) *tls.Config {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bastion"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
}

// serve accepts one client and runs fn on it.
func serve(t *testing.T, fn func(*rdpsrv.Conn) error) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	done := make(chan error, 1)
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = nc.Close() }()
		c, err := rdpsrv.Accept(context.Background(), nc, serverTLS(t))
		if err != nil {
			done <- err
			return
		}
		done <- fn(c)
	}()
	return ln.Addr().String(), done
}

func TestSessionEndToEnd(t *testing.T) {
	got := make(chan rdpsrv.ClientInfo, 1)
	keys := make(chan rdpsrv.Event, 4)
	addr, done := serve(t, func(c *rdpsrv.Conn) error {
		got <- c.Info
		if err := c.License(); err != nil {
			return err
		}
		if err := c.Activate(64, 32); err != nil {
			return err
		}
		for {
			ev, err := c.ReadEvent()
			if err != nil {
				return err
			}
			switch ev.Kind {
			case rdpsrv.Refresh:
				img := image.NewRGBA(image.Rect(0, 0, 64, 32))
				for i := range img.Pix {
					img.Pix[i] = 0xff
				}
				img.Set(1, 1, color.RGBA{R: 0x10, G: 0x20, B: 0x30, A: 0xff})
				if err := c.WriteBitmaps(img, []image.Rectangle{img.Bounds()}); err != nil {
					return err
				}
				// A desktop without a pointer yet: hidden, never a panic.
				var none *image.RGBA
				if err := c.SetPointer(none, 0, 0); err != nil {
					return err
				}
				if err := c.SetPointer(image.NewRGBA(image.Rect(0, 0, 8, 8)), 1, 1); err != nil {
					return err
				}
			case rdpsrv.Key:
				keys <- ev
				if ev.Release {
					c.Disconnect(rdpsrv.ErrInfoLogoff)
					return nil
				}
			}
		}
	})
	cl, err := rdptest.Dial(addr, rdptest.Options{User: "ticket", Password: "x", Width: 1024, Height: 768, Bpp: 32, KeyboardLayout: 0x40c})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cl.Close() }()
	info := <-got
	if info.User != "ticket" || info.Password != "x" || info.KeyboardLayout != 0x40c || info.Bpp != 32 {
		t.Fatalf("client info: %+v", info)
	}
	if cl.Width != 64 || cl.Height != 32 {
		t.Fatalf("demand active %dx%d", cl.Width, cl.Height)
	}
	var pixels int
	for pixels < 64*32 {
		u, err := cl.Next(5 * time.Second)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range u.Bitmaps {
			if b.Bpp != 32 {
				t.Fatalf("bpp %d", b.Bpp)
			}
			pixels += (b.Right - b.Left + 1) * (b.Bottom - b.Top + 1)
		}
	}
	if err := cl.Key(0x10, false); err != nil {
		t.Fatal(err)
	}
	if err := cl.Key(0x10, true); err != nil {
		t.Fatal(err)
	}
	if ev := <-keys; ev.Code != 0x10 || ev.Release {
		t.Fatalf("key %+v", ev)
	}
	for {
		_, err := cl.Next(5 * time.Second)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			break
		}
	}
	if cl.ErrorInfo != rdpsrv.ErrInfoLogoff {
		t.Fatalf("error info %#x", cl.ErrorInfo)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestStaticChannels connects with as many static channels as real clients
// ask for: mstsc and Windows App ask for four and more, and every channel
// needs an MCS ID of its own, the user's included.
func TestStaticChannels(t *testing.T) {
	for _, n := range []int{0, 1, 3, 4, 5, 31} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			names := append([]string{}, "rdpdr", "rdpsnd", "cliprdr", "drdynvc")
			for i := len(names); i < n; i++ {
				names = append(names, "chan"+strconv.Itoa(i))
			}
			names = names[:n]
			last := make(chan string, 1)
			addr, done := serve(t, func(c *rdpsrv.Conn) error {
				if err := c.License(); err != nil {
					return err
				}
				if err := c.Activate(64, 32); err != nil {
					return err
				}
				for {
					ev, err := c.ReadEvent()
					if err != nil {
						return err
					}
					switch {
					case ev.Kind == rdpsrv.Refresh && n == 0:
						return nil
					case ev.Kind == rdpsrv.Channel:
						last <- ev.Channel + ":" + string(ev.Data)
						return nil
					}
				}
			})
			cl, err := rdptest.Dial(addr, rdptest.Options{User: "ticket", Password: "x", Width: 1024, Height: 768, Bpp: 32, Channels: names})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cl.Close() }()
			if n > 0 {
				// The last channel is the one that met the user's own.
				if err := cl.SendChannel(names[n-1], []byte("hello")); err != nil {
					t.Fatal(err)
				}
				if got := <-last; got != names[n-1]+":hello" {
					t.Fatalf("channel message %q", got)
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNoTLSIsRefused(t *testing.T) {
	addr, done := serve(t, func(*rdpsrv.Conn) error { return nil })
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = nc.Close() }()
	// X.224 Connection Request with RDP_NEG_REQ asking for standard security only.
	cr := []byte{0x0e, 0xe0, 0, 0, 0, 0, 0, 0x01, 0, 0x08, 0, 0, 0, 0, 0}
	if _, err := nc.Write(append([]byte{3, 0, 0, byte(4 + len(cr))}, cr...)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, rdpsrv.ErrNoTLS) {
		t.Fatalf("err = %v, want ErrNoTLS", err)
	}
}

func TestGarbageIsRefused(t *testing.T) {
	addr, done := serve(t, func(*rdpsrv.Conn) error { return nil })
	nc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = nc.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	_ = nc.Close()
	if err := <-done; err == nil {
		t.Fatal("garbage accepted")
	}
}
