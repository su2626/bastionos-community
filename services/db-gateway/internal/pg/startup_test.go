// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

// startup runs handle over a TLS client that sends the startup
// parameters, and returns the first message the gateway answers.
func startup(t *testing.T, params [][2]string) message {
	t.Helper()
	clientSide, gwSide := net.Pipe()
	t.Cleanup(func() { _ = clientSide.Close() })
	s := &Server{TLS: selfSigned(t), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	go s.handle(t.Context(), gwSide)
	_ = clientSide.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := clientSide.Write(codeMessage(sslRequestCode, nil)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(clientSide, b[:]); err != nil || b[0] != 'S' {
		t.Fatalf("SSLRequest: %q %v", b[0], err)
	}
	tc := tls.Client(clientSide, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) // #nosec G402 -- a test against a self-signed gateway
	if err := tc.HandshakeContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write(startupMessage(params)); err != nil {
		t.Fatal(err)
	}
	m, err := readMessage(tc, 4096)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestStartupOptionsAreRefused(t *testing.T) {
	for _, options := range []string{
		"-c role=dbadmin",
		"-c search_path=evil,public",
		"--session_authorization=postgres",
		"-c default_transaction_read_only=off",
		"x",
	} {
		m := startup(t, [][2]string{{"user", "bob#app@pg"}, {"database", "app"}, {"options", options}})
		if m.typ != 'E' {
			t.Fatalf("options %q: message %q, want an ErrorResponse", options, m.typ)
		}
		body := string(m.body)
		if !strings.Contains(body, "C"+stateAuthSpec+"\x00") || !strings.Contains(body, msgOptions) {
			t.Fatalf("options %q: %q", options, body)
		}
	}
}

func TestStartupWithoutOptionsGoesOn(t *testing.T) {
	// No options, or an empty one (some drivers always send the key): the
	// gateway goes on and asks for the token.
	for _, params := range [][][2]string{
		{{"user", "bob#app@pg"}, {"database", "app"}},
		{{"user", "bob#app@pg"}, {"options", ""}},
		{{"user", "bob#app@pg"}, {"options", "  "}},
	} {
		m := startup(t, params)
		if m.typ != 'R' {
			t.Fatalf("%v: message %q %q, want an authentication request", params, m.typ, m.body)
		}
	}
}

// Only the fixed list reaches the server: options and the settings a
// client may send as startup parameters of their own do not.
func TestUpstreamStartupRelaysOnlyTheFixedList(t *testing.T) {
	client := startupMessage([][2]string{
		{"user", "bob#app@pg"},
		{"database", "app"},
		{"application_name", "psql"},
		{"client_encoding", "UTF8"},
		{"DateStyle", "ISO"},
		{"TimeZone", "UTC"},
		{"extra_float_digits", "2"},
		{"options", "-c role=dbadmin"},
		{"role", "dbadmin"},
		{"search_path", "evil,public"},
		{"session_authorization", "postgres"},
		{"default_transaction_read_only", "off"},
		{"replication", "database"},
		{"Options", "-c role=dbadmin"},
		{"_pq_.anything", "1"},
	})
	params, err := startupParams(client[8:])
	if err != nil {
		t.Fatal(err)
	}
	got := upstreamStartup("app_rw", params)
	want := [][2]string{
		{"user", "app_rw"},
		{"database", "app"},
		{"application_name", "psql"},
		{"client_encoding", "UTF8"},
		{"DateStyle", "ISO"},
		{"TimeZone", "UTC"},
		{"extra_float_digits", "2"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("relayed %v, want %v", got, want)
	}
	// And on the wire: none of the refused names or values.
	wire := string(startupMessage(got))
	for _, s := range []string{"options", "Options", "role", "search_path", "session_authorization", "read_only", "replication", "_pq_", "dbadmin", "evil", "bob#"} {
		if strings.Contains(wire, s) {
			t.Fatalf("%q reached the server: %q", s, wire)
		}
	}
	for _, k := range relayedStartup {
		if strings.EqualFold(k, "options") {
			t.Fatal("options is relayed")
		}
	}
}
