// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"reflect"
	"strings"
	"testing"
)

// step is what the user sent, then what the terminal displayed in answer.
// The sessions below were captured from bash 5.2 and dash in a pty.
type step struct{ in, out string }

func screenLines(cols int, steps []step) []string {
	var t lineScreen
	t.Resize(cols)
	var got []string
	for _, s := range steps {
		// Keys are typed one at a time, as people do.
		for i := range len(s.in) {
			t.Input([]byte{s.in[i]})
		}
		// The display may arrive in pieces, cut anywhere.
		for i := range len(s.out) {
			got = append(got, t.Output([]byte{s.out[i]})...)
		}
	}
	return got
}

func TestLineScreenWithALineEditor(t *testing.T) {
	steps := []step{
		{"", "\x1b[?2004hu@h:~$ "},
		{"echo hello\r", "echo hello\r\n\x1b[?2004l\rhello\r\n\x1b[?2004hu@h:~$ "},
		// Typed one key at a time at 40 columns: readline wraps with " \r".
		{"echo 0123456789012345678901234567890123456789abcdef\r", "echo 0123456789012345678901234567 \r890123456789abcdef\r\n\x1b[?2004l\r0123456789012345678901234567890123456789abcdef\r\n\x1b[?2004hu@h:~$ "},
		// A password read without echo, then the next prompt.
		{"read -s p\r", "read -s p\r\n\x1b[?2004l\r"},
		{"secret\r", "\x1b[?2004hu@h:~$ "},
		// A bracketed paste of two lines, accepted with Enter.
		{"\x1b[200~echo c\recho d\r\x1b[201~", "\x1b[7mecho c\x1b[27m\r\n\r\x1b[7mecho d\x1b[27m\r\n\r"},
		{"\r", "\x1b[A\x1b[A\x1b[C\x1b[C\x1b[C\x1b[C\x1b[C\x1b[C\x1b[Cecho c\r\n\recho d\r\n\r\x1b[A\r\n\x1b[?2004l\rc\r\nd\r\n\x1b[?2004hu@h:~$ "},
		// Output without a final newline, before the prompt.
		{"printf x\r", "printf x\r\n\x1b[?2004l\rx\x1b[?2004hu@h:~$ "},
		// Ctrl-C drops the line.
		{"echo y\x03", "echo y^C\x1b[?2004l\r\x1b[?2004h\x1b[?2004l\r\r\n\x1b[?2004hu@h:~$ "},
		// What another program reads is not a command.
		{"cat\r", "cat\r\n\x1b[?2004l\r"},
		{"not a command\r", "not a command\r\nnot a command\r\n"},
		{"\x04", "\x1b[?2004hu@h:~$ "},
		// Backspace, history and editing in the middle of the line.
		{"ls\x7f\x7fecho x\r", "ls\b\x1b[K\b\x1b[Kecho x\r\n\x1b[?2004l\rx\r\n\x1b[?2004hu@h:~$ "},
		{"\x1b[A\r", "echo x\r\n\x1b[?2004l\rx\r\n\x1b[?2004hu@h:~$ "},
		{"echo a\x1b[Db\r", "echo a\bba\b\r\n\x1b[?2004l\rba\r\n\x1b[?2004hu@h:~$ "},
		// A full-screen program on the alternate screen.
		{"vi -c q\r", "vi -c q\r\n\x1b[?2004l\r\x1b[?1049h\x1b[22;0;0t\x1b[?1h\x1b=\x1b[?2004h\x1b[1;24r\x1b[m\x1b[H\x1b[2J\x1b[24;1H:wq\r\n\x1b[?2004l\x1b[?1l\x1b>\x1b[?1049l\x1b[23;0;0t\x1b[?2004hu@h:~$ "},
		// Colors, a title, UTF-8.
		{"echo été\r", "\x1b]0;title\x07echo \x1b[1mété\x1b[0m\r\n\x1b[?2004l\rété\r\n\x1b[?2004h\x1b[32mu@h\x1b[0m:~$ "},
		{"ls -la\r", "ls -la\r\n\x1b[?2004l\r"},
	}
	want := []string{
		"echo hello",
		"echo 0123456789012345678901234567890123456789abcdef",
		"read -s p",
		"echo c\necho d",
		"printf x",
		"cat",
		"echo x",
		"echo x",
		"echo ba",
		"vi -c q",
		"echo été",
		"ls -la",
	}
	if got := screenLines(40, steps); !reflect.DeepEqual(got, want) {
		t.Errorf("lines:\n got %q\nwant %q", got, want)
	}
}

func TestLineScreenWithoutALineEditor(t *testing.T) {
	// bash without bracketed paste.
	bash := []step{
		{"", "u$ "},
		{"echo hello\r", "echo hello\r\nhello\r\nu$ "},
		{"read -s p\r", "read -s p\r\n"},
		{"secret\r", "u$ "},
		{"echo z\r", "echo z\r\nz\r\nu$ "},
		{"ls\x7f\x7fecho q\r", "ls\b\x1b[K\b\x1b[Kecho q\r\nq\r\nu$ "},
	}
	if got, want := screenLines(80, bash), []string{"echo hello", "read -s p", "echo z", "echo q"}; !reflect.DeepEqual(got, want) {
		t.Errorf("bash: got %q, want %q", got, want)
	}
	dash := []step{
		{"", "$ "},
		{"echo hello\r", "echo hello\r\nhello\r\n$ "},
		{"stty -echo; read p; stty echo\r", "stty -echo; read p; stty echo\r\n"},
		{"secret\r", "$ "},
		{"echo z\r", "echo z\r\nz\r\n$ "},
	}
	if got, want := screenLines(0, dash), []string{"echo hello", "stty -echo; read p; stty echo", "echo z"}; !reflect.DeepEqual(got, want) {
		t.Errorf("dash: got %q, want %q", got, want)
	}
}

func TestLineScreenNeverShowsWhatWasNotDisplayed(t *testing.T) {
	steps := []step{
		{"", "\x1b[?2004hu$ "},
		{"sudo id\r", "sudo id\r\n\x1b[?2004l\r[sudo] password for u: "},
		{"hunter2\r", "\r\nuid=0(root)\r\n\x1b[?2004hu$ "},
		{"echo ok\r", "echo ok\r\n\x1b[?2004l\rok\r\n\x1b[?2004hu$ "},
	}
	got := screenLines(80, steps)
	if want := []string{"sudo id", "echo ok"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, l := range got {
		if strings.Contains(l, "hunter2") {
			t.Fatal("a password typed without echo was recorded")
		}
	}
}

func TestLineScreenBounds(t *testing.T) {
	var s lineScreen
	s.Resize(80)
	s.Output([]byte("\x1b[?2004h$ "))
	s.Input([]byte("x\r"))
	long := strings.Repeat("y", 3*maxLineCells)
	got := s.Output([]byte(long + "\r\n\x1b[?2004l"))
	if len(got) != 1 || len(got[0]) > maxLineCells {
		t.Fatalf("a long line is bounded: got %d lines, %d bytes", len(got), len(got[0]))
	}
	// Cursor moves, sequences and garbage never panic.
	s.Output([]byte("\x1b[99999A\x1b[99999B\x1b[99999C\x1b[99999@\x1b[99999P\x1b[99999X\x1b[;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;m\xff\xfe\x1b"))
	s.Output([]byte("[2J\x1b[1;1H\x1b]2;" + long + "\x1b\\\t\t\t\b\b\b\x1bc"))
	s.Resize(0)
	s.Output([]byte(long))
}

// cells counts what the model holds.
func (t *lineScreen) cells() int {
	n := 0
	for _, r := range t.rows {
		n += cap(r)
	}
	return n + cap(t.rows) + cap(t.hard)
}

func TestLineScreenMemoryIsBounded(t *testing.T) {
	for _, cols := range []int{0, 1, 80, 10000} {
		var s lineScreen
		s.Resize(cols)
		s.Output([]byte("\x1b[?2004h$ "))
		s.Input([]byte("x"))
		// The cursor sent far down, then a line feed (the reported case).
		s.Output([]byte(strings.Repeat("\x1b[100000E", 10) + strings.Repeat("\x1b[100000B", 10) + "\r\n"))
		// Line feeds, insertions, characters, wide moves.
		s.Output([]byte(strings.Repeat("\n", 100000)))
		s.Output([]byte(strings.Repeat("y\x1b[100000@", 1000)))
		s.Output([]byte(strings.Repeat("z", 3*maxLineCells) + "\x1b[100000C" + strings.Repeat("w", 1000)))
		if s.row > maxLineCells || len(s.rows) > maxLineCells+1 {
			t.Fatalf("%d columns: row %d, %d rows", cols, s.row, len(s.rows))
		}
		if n := s.cells(); n > 5*maxLineCells {
			t.Fatalf("%d columns: %d cells held", cols, n)
		}
	}
}

func FuzzLineScreen(f *testing.F) {
	f.Add([]byte("ls\r"), []byte("\x1b[?2004h$ ls\r\n\x1b[?2004l"), 80)
	f.Add([]byte("\x1b[200~a\rb\x1b[201~\r"), []byte("\x1b[?1049h\x1b[2J\x1b[?1049l\x1b[3A\x1b[5@\x1b[2P\xe2\x82"), 0)
	f.Fuzz(func(t *testing.T, in, out []byte, cols int) {
		var s lineScreen
		s.Resize(cols % 400)
		s.Input(in)
		for _, l := range s.Output(out) {
			if len(l) > 4*maxLineCells {
				t.Fatalf("line of %d bytes", len(l))
			}
		}
		s.Input(in)
		s.Output(out)
	})
}
