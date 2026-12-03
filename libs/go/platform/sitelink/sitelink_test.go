// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package sitelink

import (
	"errors"
	"strings"
	"testing"
)

func TestReadLine(t *testing.T) {
	r := strings.NewReader(Hello + "bcn_abc\r\nSSH-2.0-next")
	line, err := ReadLine(r)
	if err != nil || line != Hello+"bcn_abc" {
		t.Fatalf("line %q, %v", line, err)
	}
	if rest := r.Len(); rest != len("SSH-2.0-next") {
		t.Fatalf("read past the line: %d bytes left", rest)
	}
	if token, ok := Token(line); !ok || token != "bcn_abc" {
		t.Fatalf("token %q %v", token, ok)
	}
	if _, err := ReadLine(strings.NewReader(strings.Repeat("a", MaxLine+10) + "\n")); !errors.Is(err, ErrLine) {
		t.Fatalf("long line: %v", err)
	}
	if _, err := ReadLine(strings.NewReader("no end")); err == nil {
		t.Fatal("a line without an end was accepted")
	}
	for _, bad := range []string{"", "GET / HTTP/1.1", Hello, Hello + "a b"} {
		if _, ok := Token(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}
