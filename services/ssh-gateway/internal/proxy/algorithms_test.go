// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// kexWith runs a key exchange between a server offering sshAlgorithms
// and a client limited to client.
func kexWith(t *testing.T, client ssh.Config) error {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := &ssh.ServerConfig{Config: sshAlgorithms(), NoClientAuth: true}
	srv.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		a, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = a.Close() }()
		_, _, _, _ = ssh.NewServerConn(a, srv)
	}()
	b, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = b.SetDeadline(time.Now().Add(10 * time.Second))
	_, _, _, err = ssh.NewClientConn(b, "gateway", &ssh.ClientConfig{Config: client, User: "u", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	_ = b.Close()
	<-done
	return err
}

func TestSSHAlgorithms(t *testing.T) {
	for _, weak := range []ssh.Config{
		{KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1}},
		{KeyExchanges: []string{ssh.KeyExchangeDH14SHA256}},
		{KeyExchanges: []string{ssh.KeyExchangeECDHP256}},
		{KeyExchanges: []string{ssh.KeyExchangeECDHP384}},
		{KeyExchanges: []string{ssh.KeyExchangeECDHP521}},
		{MACs: []string{ssh.HMACSHA1}, Ciphers: []string{ssh.CipherAES128CTR}},
		{MACs: []string{ssh.InsecureHMACSHA196}, Ciphers: []string{ssh.CipherAES128CTR}},
		{MACs: []string{ssh.HMACSHA256}, Ciphers: []string{ssh.CipherAES128CTR}},
	} {
		if err := kexWith(t, weak); err == nil {
			t.Errorf("%+v: accepted", weak)
		}
	}
	for _, ok := range []ssh.Config{
		{},
		{KeyExchanges: []string{ssh.KeyExchangeCurve25519}},
		{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		{KeyExchanges: []string{ssh.KeyExchangeCurve25519}, Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA256ETM}},
	} {
		if err := kexWith(t, ok); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
}
