// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package redis

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestSplitInline(t *testing.T) {
	cases := []struct {
		in   string
		want []string
		err  bool
	}{
		{"PING", []string{"PING"}, false},
		{"  set  k   v ", []string{"set", "k", "v"}, false},
		{`SET k "a b\n\x41\"c"`, []string{"SET", "k", "a b\nA\"c"}, false},
		{`SET k 'it\'s'`, []string{"SET", "k", "it's"}, false},
		{`SET k ""`, []string{"SET", "k", ""}, false},
		{"", nil, false},
		{`SET k "open`, nil, true},
		{`SET k "a"b`, nil, true},
		{`SET k 'a'b`, nil, true},
	}
	for _, c := range cases {
		got, err := splitInline([]byte(c.in))
		if (err != nil) != c.err {
			t.Errorf("%q: error %v", c.in, err)
			continue
		}
		if c.err {
			continue
		}
		var s []string
		for _, a := range got {
			s = append(s, string(a))
		}
		if strings.Join(s, "|") != strings.Join(c.want, "|") || len(s) != len(c.want) {
			t.Errorf("%q: %q, want %q", c.in, s, c.want)
		}
	}
}

func TestReadCommand(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("*2\r\n$3\r\nGET\r\n$1\r\nk\r\nPING\r\n*0\r\n"))
	args, err := readCommand(r, maxCommand)
	if err != nil || len(args) != 2 || string(args[0]) != "GET" || string(args[1]) != "k" {
		t.Fatalf("array: %q %v", args, err)
	}
	if args, err = readCommand(r, maxCommand); err != nil || len(args) != 1 || string(args[0]) != "PING" {
		t.Fatalf("inline: %q %v", args, err)
	}
	if args, err = readCommand(r, maxCommand); err != nil || len(args) != 0 {
		t.Fatalf("empty: %q %v", args, err)
	}
	for in, want := range map[string]error{
		"*1\r\n:1\r\n":                     errProtocol, // not a bulk string
		"*1\r\n$3\r\nGETX\r\n":             errProtocol, // length and contents disagree
		"*x\r\n":                           errProtocol,
		"*1\r\n$-1\r\n":                    errProtocol,
		"*2\r\n$40\r\n" + "x":              errTooLarge, // over the limit of 32
		"*99999999999\r\n":                 errTooLarge,
		strings.Repeat("a", 70<<10):        errTooLarge, // inline line too long
		"*1\r\n$100000000000000000000\r\n": errProtocol,
	} {
		_, err := readCommand(bufio.NewReader(strings.NewReader(in)), 32)
		if !errors.Is(err, want) {
			t.Errorf("%.30q: %v, want %v", in, err, want)
		}
	}
	if got := encodeCommand([][]byte{[]byte("SET"), []byte("k"), {}}); string(got) != "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$0\r\n\r\n" {
		t.Fatalf("encode: %q", got)
	}
}

func TestCopyReply(t *testing.T) {
	replies := []string{
		"+OK\r\n",
		"-ERR wrong\r\n",
		":42\r\n",
		"$5\r\nhello\r\n",
		"$-1\r\n",
		"*-1\r\n",
		"*2\r\n$1\r\na\r\n*1\r\n:1\r\n",
		"%1\r\n+key\r\n~2\r\n,1.5\r\n#t\r\n",
		"_\r\n",
		"(12345678901234567890\r\n",
		"!3\r\nbad\r\n",
		"=7\r\ntxt:abc\r\n",
		"|1\r\n+ttl\r\n:3\r\n$1\r\nv\r\n",
	}
	in := strings.Join(replies, "") + ">2\r\n+message\r\n$1\r\nm\r\n"
	r := bufio.NewReader(strings.NewReader(in))
	for _, want := range replies {
		var b bytes.Buffer
		push, err := copyReply(r, &b)
		if err != nil || push || b.String() != want {
			t.Fatalf("copy %q: %q %v %v", want, b.String(), push, err)
		}
	}
	var b bytes.Buffer
	if push, err := copyReply(r, &b); err != nil || !push {
		t.Fatalf("push: %v %v", push, err)
	}
	for _, bad := range []string{"?x\r\n", "$?\r\n", "$" + "9999999999999\r\n", strings.Repeat("*1\r\n", maxDepth+2) + ":1\r\n"} {
		if _, err := copyReply(bufio.NewReader(strings.NewReader(bad)), &bytes.Buffer{}); !errors.Is(err, errProtocol) {
			t.Errorf("%.20q: %v", bad, err)
		}
	}
}

func TestRenderAndSecrets(t *testing.T) {
	args := func(s ...string) [][]byte {
		out := make([][]byte, len(s))
		for i := range s {
			out[i] = []byte(s[i])
		}
		return out
	}
	cases := []struct {
		in       [][]byte
		want     string
		redacted bool
	}{
		{args("set", "k", "a b"), `SET k "a b"`, false},
		{args("get", "\x00\xff", `q"`), `GET "\x00\xff" "q\""`, false},
		{args("set", "k", "été"), `SET k été`, false},
		{args("set", "k", ""), `SET k ""`, false},
		{args("config", "set", "requirepass", "s3cret", "maxmemory", "1gb"), `CONFIG set requirepass *** maxmemory 1gb`, true},
		{args("CONFIG", "SET", "primaryauth", "x"), `CONFIG SET primaryauth ***`, true},
		{args("acl", "setuser", "bob", "on", ">pw", "~*", "+@all", "#abc"), `ACL setuser bob on *** ~* +@all ***`, true},
		{args("MIGRATE", "h", "6379", "", "0", "5000", "COPY", "AUTH2", "u", "pw", "KEYS", "AUTH", "k"), `MIGRATE h 6379 "" 0 5000 COPY AUTH2 u *** KEYS AUTH k`, true},
		{args("MIGRATE", "h", "6379", "k", "0", "5000", "AUTH", "pw"), `MIGRATE h 6379 k 0 5000 AUTH ***`, true},
		{args("HELLO", "3", "AUTH", "u", "pw", "SETNAME", "n"), `HELLO 3 AUTH u *** SETNAME n`, true},
		{args("AUTH", "u", "pw"), `AUTH *** ***`, true},
		{args("CONFIG", "SET", "requirepass"), `CONFIG SET requirepass`, false},
	}
	for _, c := range cases {
		it := commandRecord(c.in)
		if it.Command != c.want || it.Redacted != c.redacted || it.Source != "redis" {
			t.Errorf("%q: %q %v, want %q %v", c.in, it.Command, it.Redacted, c.want, c.redacted)
		}
	}
	long := commandRecord(args("SET", "k", strings.Repeat("x", 5000)))
	if !long.Truncated || len(long.Command) > 4096 {
		t.Fatalf("long: %d %v", len(long.Command), long.Truncated)
	}
}
