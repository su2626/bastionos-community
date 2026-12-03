// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestPipe(t *testing.T) {
	p := NewPipe()
	ctx := t.Context()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := p.Accept()
		if err != nil {
			t.Error(err)
		}
		accepted <- c
	}()
	client, closed, err := p.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted

	// A write does not wait for the other side to read.
	if _, err := server.Write([]byte("notice")); err != nil {
		t.Fatal(err)
	}
	// Deadlines end a read that waits.
	_ = server.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	var ne net.Error
	if _, err := server.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline: %v", err)
	}
	// Closing the server's end: the client reads what is left, then EOF,
	// and the session's end is told.
	_ = server.Close()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("end not told")
	}
	b, err := io.ReadAll(client)
	if err != nil || string(b) != "notice" {
		t.Fatalf("read %q %v", b, err)
	}
	if _, err := client.Write([]byte("x")); err == nil {
		t.Fatal("write to a closed end")
	}
	if server.RemoteAddr().String() != "127.0.0.1:0" {
		t.Fatalf("remote %s", server.RemoteAddr())
	}

	// A closed pipe accepts nothing more.
	_ = p.Close()
	if _, err := p.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept: %v", err)
	}
	if _, _, err := p.DialContext(context.Background()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial: %v", err)
	}
}
