// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// ldapsAnswering is an LDAPS server for 127.0.0.1 that answers every bind
// with code (0 success, 49 invalid credentials). It returns the directory's
// CA, its URL and how many binds it got.
func ldapsAnswering(t *testing.T, code byte) (string, string, *atomic.Int32) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var binds atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 512)
				for {
					n, err := c.Read(buf)
					if err != nil || n < 5 || buf[0] != 0x30 {
						return
					}
					i := 2
					if buf[1]&0x80 != 0 {
						i += int(buf[1] & 0x7f)
					}
					if i+2 >= n || buf[i] != 0x02 || buf[i+1] != 0x01 {
						return
					}
					id := buf[i+2]
					if i+3 >= n || buf[i+3] != 0x60 { // not a BindRequest (an unbind): done
						return
					}
					binds.Add(1)
					// BindResponse: resultCode, matchedDN "", diagnosticMessage "".
					if _, err := c.Write([]byte{0x30, 0x0c, 0x02, 0x01, id, 0x61, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00}); err != nil {
						return
					}
				}
			}()
		}
	}()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(ca), "ldaps://" + ln.Addr().String(), &binds
}

// A refused bind is the directory's answer even when fallbacks are set and
// the caller has a deadline: it is not tried again on the next server,
// which would multiply failed binds against the account's lockout.
func TestRefusedBindIsNotTriedOnTheFallbacks(t *testing.T) {
	ca, first, firstBinds := ldapsAnswering(t, 49)
	_, second, secondBinds := ldapsAnswering(t, 49)
	d := Directory{URL: first, FallbackURLs: []string{second}, BindDN: "cn=admin", CAPEM: ca}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	src, err := DialLDAP(ctx, d, "stale-password")
	if err == nil {
		_ = src.Close()
		t.Fatal("dial succeeded")
	}
	var fe *FailureError
	if !errors.As(err, &fe) || fe.Code != "BIND_FAILED" {
		t.Fatalf("err = %v, want BIND_FAILED", err)
	}
	if firstBinds.Load() != 1 || secondBinds.Load() != 0 {
		t.Fatalf("binds: first %d, second %d", firstBinds.Load(), secondBinds.Load())
	}
}

// The connection returned after a successful bind with fallbacks and a
// deadline is open: ending the attempt does not close it.
func TestSuccessfulBindReturnsAnOpenConnection(t *testing.T) {
	ca, first, _ := ldapsAnswering(t, 0)
	d := Directory{URL: first, FallbackURLs: []string{"ldaps://127.0.0.1:1"}, BindDN: "cn=admin", CAPEM: ca}
	for range 50 {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		src, err := DialLDAP(ctx, d, "secret")
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond) // let a late watch fire, if any
		if src.(*ldapSource).conn.IsClosing() {
			cancel()
			t.Fatal("the connection returned is closed")
		}
		_ = src.Close()
		cancel()
	}
}
