// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package casttext

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

type ev struct {
	at   float64
	data string
}

func cast(header string, evs ...ev) string {
	var b strings.Builder
	b.WriteString(header + "\n")
	for _, e := range evs {
		d, _ := json.Marshal(e.data)
		b.WriteString("[" + strconv.FormatFloat(e.at, 'f', -1, 64) + `, "o", ` + string(d) + "]\n")
	}
	return b.String()
}

const term = `{"version": 2, "width": 80, "height": 24, "timestamp": 1}`

func texts(r Result) []string {
	var out []string
	for _, l := range r.Lines {
		out = append(out, l.Text)
	}
	return out
}

func TestLinesAsTheTerminalShowedThem(t *testing.T) {
	in := cast(term,
		ev{0.1, "\x1b]0;user@web: ~\x07\x1b[01;32muser@web\x1b[00m:~$ "},
		// rm -rx, corrected with backspace (as bash echoes it).
		ev{1.0, "r"}, ev{1.1, "m"}, ev{1.2, " -rx"}, ev{1.3, "\b\x1b[K"}, ev{1.4, "f /tmp/x"},
		ev{2.5, "\r\n"},
		// A progress bar redrawn with carriage returns.
		ev{3, "10%\r50%\r100% done\r\n"},
		// Cursor left and insert, as readline does in the middle of a line.
		ev{4, "select * from invoces"}, ev{4.1, "\x1b[3D\x1b[1@i"}, ev{4.2, "\r\n"},
		// Tabs, a blank line, a full-screen move.
		ev{5, "a\tb\r\n\r\n"}, ev{6, "\x1b[5;1Htop line\x1b[6;1Hnext"},
	)
	res, err := Extract(strings.NewReader(in), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"user@web:~$ rm -rf /tmp/x", "100% done", "select * from invoices", "a       b", "top line", "next"}
	if got := texts(res); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("lines:\n got %q\nwant %q", got, want)
	}
	if res.Lines[0].AtMS != 2500 || res.Lines[1].AtMS != 3000 {
		t.Fatalf("offsets: %+v", res.Lines[:2])
	}
	if res.Truncated {
		t.Fatal("truncated")
	}
}

func TestSequencesSplitAcrossEvents(t *testing.T) {
	in := cast(term, ev{0, "ab\x1b"}, ev{0.5, "[3"}, ev{0.6, "1mcd\x1b[0m\x1b]8;;http://x\x1b"}, ev{0.7, "\\link\n"})
	res, err := Extract(strings.NewReader(in), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := texts(res); len(got) != 1 || got[0] != "abcdlink" {
		t.Fatalf("got %q", got)
	}
}

func TestCleanAndLimits(t *testing.T) {
	in := cast(term, ev{0, "export DB_PASSWORD=hunter2\n"}, ev{1, strings.Repeat("x", MaxLineRunes+50) + "\n"})
	res, err := Extract(strings.NewReader(in), func(s string) string { return strings.ReplaceAll(s, "hunter2", "***") })
	if err != nil {
		t.Fatal(err)
	}
	if res.Lines[0].Text != "export DB_PASSWORD=***" {
		t.Fatalf("clean: %q", res.Lines[0].Text)
	}
	if n := len([]rune(res.Lines[1].Text)); n != MaxLineRunes {
		t.Fatalf("line of %d runes", n)
	}
	var b strings.Builder
	b.WriteString(term + "\n")
	for range MaxLines + 10 {
		b.WriteString(`[1.0, "o", "line\r\n"]` + "\n")
	}
	res, err = Extract(strings.NewReader(b.String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Lines) != MaxLines {
		t.Fatalf("truncated %v with %d lines", res.Truncated, len(res.Lines))
	}
}

func TestNotText(t *testing.T) {
	_, err := Extract(strings.NewReader(`{"version": 2, "width": 1024, "height": 768, "bastion_kind": "guacamole"}`+"\n"), nil)
	if !errors.Is(err, ErrNotText) {
		t.Fatalf("desktop: %v", err)
	}
	for _, in := range []string{"", "not json\n", `{"version": 1}` + "\n", term + "\nnot json\n", term + "\n[1]\n"} {
		if _, err := Extract(strings.NewReader(in), nil); !errors.Is(err, ErrFormat) {
			t.Fatalf("%q: %v", in, err)
		}
	}
}

func TestLastLineWithoutNewline(t *testing.T) {
	res, err := Extract(strings.NewReader(cast(term, ev{0, "$ exit"}, ev{2, "\x1b[?2004l"})), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Lines) != 1 || res.Lines[0].Text != "$ exit" || res.Lines[0].AtMS != 2000 {
		t.Fatalf("%+v", res.Lines)
	}
}
