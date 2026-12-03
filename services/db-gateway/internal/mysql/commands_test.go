// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Commands of the protocol other than statements: those that read or
// change no data are relayed, COM_FIELD_LIST is recorded as SHOW COLUMNS,
// every other one is refused before the server sees it (PT3-DBWIRE-01).
func TestCommandsOtherThanStatements(t *testing.T) {
	client, gwClient := net.Pipe()
	gwServer, server := net.Pipe()
	defer func() { _ = client.Close(); _ = server.Close() }()
	policies, err := dbcore.NewPolicies(dbcore.Grant{}, dbcore.MySQL)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var recorded []string
	record := func(it dbcore.CommandItem) bool {
		mu.Lock()
		defer mu.Unlock()
		recorded = append(recorded, it.Command)
		return true
	}
	s := &Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var quit atomic.Bool
	go func() { _ = s.fromClient(gwClient, gwServer, dbcore.Grant{}, policies, record, &quit, newPrepared()) }()

	seen := make(chan []byte, 8)
	go func() {
		r := bufio.NewReader(server)
		for {
			p, err := readPacket(r, maxPayload)
			if err != nil {
				close(seen)
				return
			}
			seen <- p.payload
		}
	}()
	cr := bufio.NewReader(client)
	send := func(payload ...byte) {
		t.Helper()
		if err := writePacket(client, 0, payload); err != nil {
			t.Fatal(err)
		}
	}
	relayed := func(cmd byte) {
		t.Helper()
		select {
		case p := <-seen:
			if len(p) == 0 || p[0] != cmd {
				t.Fatalf("server got %x, want command %x", p, cmd)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("command %x not relayed", cmd)
		}
	}
	refused := func(cmd byte) {
		t.Helper()
		p, err := readPacket(cr, maxPayload)
		if err != nil || len(p.payload) == 0 || p.payload[0] != 0xff {
			t.Fatalf("command %x: %x %v, want an error packet", cmd, p.payload, err)
		}
	}

	send(comPing)
	relayed(comPing)
	for _, cmd := range []byte{0x0a, 0x0c, 0x07, 0x0d, 0x08, 0x00} { // PROCESS_INFO, PROCESS_KILL, REFRESH, DEBUG, SHUTDOWN, SLEEP
		send(cmd, 1, 0, 0, 0)
		refused(cmd)
	}
	send(append([]byte{comFieldList}, "salaries\x00%"...)...)
	relayed(comFieldList)
	mu.Lock()
	defer mu.Unlock()
	if len(recorded) != 1 || recorded[0] != "SHOW COLUMNS FROM `salaries`" {
		t.Fatalf("recorded: %q", recorded)
	}
	select {
	case p := <-seen:
		t.Fatalf("a refused command reached the server: %x", p)
	default:
	}
}
