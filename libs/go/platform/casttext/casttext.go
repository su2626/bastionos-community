// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package casttext extracts the text lines of an asciicast v2 terminal
// recording, for search (ADR-0122). Control sequences are dropped and the
// common line edits are applied (carriage return, backspace, tab,
// erase-in-line, cursor left/right/column, delete and insert characters),
// so that a line corrected at a prompt, or a progress bar, ends as the
// terminal showed it. A cursor move to another row ends the line.
package casttext

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits of one recording's text.
const (
	MaxLines     = 50000
	MaxLineRunes = 2000
	MaxBytes     = 8 << 20
	// maxEventLine bounds one line of the asciicast stream (an event).
	maxEventLine = 16 << 20
)

var (
	// ErrNotText means the recording holds no terminal text (a remote
	// desktop, ADR-0067).
	ErrNotText = errors.New("casttext: not a terminal recording")
	// ErrFormat means the stream is not an asciicast v2 recording.
	ErrFormat = errors.New("casttext: not an asciicast v2 recording")
)

// Line is one line of text and when the replay shows it whole.
type Line struct {
	// AtMS is the offset from the start of the recording, in
	// milliseconds, of the output that ended the line.
	AtMS int64
	Text string
}

// Result is the text of a recording.
type Result struct {
	Lines []Line
	// Truncated is true when a limit was reached: the rest is not kept.
	Truncated bool
}

// Extract reads an asciicast v2 stream and returns its lines. Each line
// is given to clean (when not nil) before it is kept, for redaction.
func Extract(r io.Reader, clean func(string) string) (Result, error) {
	var res Result
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxEventLine)
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return res, err
		}
		return res, ErrFormat
	}
	var h struct {
		Version int    `json:"version"`
		Kind    string `json:"bastion_kind"`
	}
	if err := json.Unmarshal(sc.Bytes(), &h); err != nil || h.Version != 2 {
		return res, ErrFormat
	}
	if h.Kind != "" {
		return res, ErrNotText
	}
	m := &model{clean: clean, res: &res}
	for sc.Scan() {
		b := sc.Bytes()
		if len(strings.TrimSpace(string(b))) == 0 {
			continue
		}
		var ev []json.RawMessage
		if err := json.Unmarshal(b, &ev); err != nil || len(ev) < 3 {
			return res, ErrFormat
		}
		var at float64
		var kind, data string
		if json.Unmarshal(ev[0], &at) != nil || json.Unmarshal(ev[1], &kind) != nil || json.Unmarshal(ev[2], &data) != nil {
			return res, ErrFormat
		}
		if kind != "o" {
			continue
		}
		ms := int64(at * 1000)
		if ms < m.last {
			ms = m.last // times never go backwards
		}
		m.last = ms
		m.feed(data, ms)
		if res.Truncated {
			return res, nil
		}
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	m.emit(m.last)
	return res, nil
}

type escState int

const (
	stText    escState = iota
	stEsc              // after ESC
	stCSI              // ESC [
	stOSC              // ESC ]
	stOSCEsc           // ESC inside an OSC (string terminator ESC \)
	stCharset          // ESC ( and the like: one more byte
	stString           // DCS, SOS, PM, APC: until ST
	stStringEsc
)

type model struct {
	clean  func(string) string
	res    *Result
	buf    []rune
	cur    int
	state  escState
	params []byte
	last   int64
	bytes  int
}

func (m *model) feed(data string, ms int64) {
	for _, c := range data {
		if m.res.Truncated {
			return
		}
		switch m.state {
		case stEsc:
			switch c {
			case '[':
				m.state, m.params = stCSI, m.params[:0]
			case ']':
				m.state = stOSC
			case '(', ')', '*', '+', '-', '.', '/', '#', '%':
				m.state = stCharset
			case 'P', 'X', '^', '_':
				m.state = stString
			case 'E': // next line
				m.emit(ms)
				m.state = stText
			default:
				m.state = stText
			}
			continue
		case stCharset:
			m.state = stText
			continue
		case stOSC:
			switch c {
			case 0x07:
				m.state = stText
			case 0x1b:
				m.state = stOSCEsc
			}
			continue
		case stOSCEsc:
			m.state = stText // ESC \ ends it; anything else too
			continue
		case stString:
			if c == 0x1b {
				m.state = stStringEsc
			}
			continue
		case stStringEsc:
			m.state = stText
			continue
		case stCSI:
			if c >= 0x40 && c <= 0x7e {
				m.csi(byte(c), ms)
				m.state = stText
			} else if len(m.params) < 64 {
				m.params = append(m.params, byte(c)) // #nosec G115 -- parameter bytes are ASCII
			}
			continue
		}
		switch c {
		case 0x1b:
			m.state = stEsc
		case '\n', 0x0b, 0x0c:
			m.emit(ms)
		case '\r':
			m.cur = 0
		case '\b':
			if m.cur > 0 {
				m.cur--
			}
		case '\t':
			n := 8 - m.cur%8
			for range n {
				m.put(' ')
			}
		case 0x9b: // 8-bit CSI
			m.state, m.params = stCSI, m.params[:0]
		default:
			if c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0) || c == utf8.RuneError {
				continue
			}
			m.put(c)
		}
	}
}

// arg returns the i-th numeric parameter of the CSI, def when absent or 0.
func (m *model) arg(i, def int) int {
	p := string(m.params)
	if strings.ContainsAny(p, "?>=<") {
		p = strings.TrimLeft(p, "?>=<")
	}
	parts := strings.Split(p, ";")
	if i >= len(parts) {
		return def
	}
	n, err := strconv.Atoi(parts[i])
	if err != nil || n <= 0 {
		return def
	}
	return min(n, MaxLineRunes)
}

func (m *model) csi(final byte, ms int64) {
	switch final {
	case 'K': // erase in line
		switch m.arg(0, 0) {
		case 0:
			if m.cur < len(m.buf) {
				m.buf = m.buf[:m.cur]
			}
		case 1:
			for i := 0; i <= m.cur && i < len(m.buf); i++ {
				m.buf[i] = ' '
			}
		case 2:
			m.buf = m.buf[:0]
		}
	case 'C', 'a': // cursor forward
		m.cur = min(m.cur+m.arg(0, 1), MaxLineRunes)
	case 'D': // cursor back
		m.cur = max(0, m.cur-m.arg(0, 1))
	case 'G', '`': // column
		m.cur = m.arg(0, 1) - 1
	case 'P': // delete characters
		if m.cur < len(m.buf) {
			n := min(m.arg(0, 1), len(m.buf)-m.cur)
			m.buf = append(m.buf[:m.cur], m.buf[m.cur+n:]...)
		}
	case '@': // insert blanks
		if m.cur < len(m.buf) {
			n := m.arg(0, 1)
			ins := make([]rune, n)
			for i := range ins {
				ins[i] = ' '
			}
			m.buf = append(m.buf[:m.cur], append(ins, m.buf[m.cur:]...)...)
			if len(m.buf) > MaxLineRunes {
				m.buf = m.buf[:MaxLineRunes]
			}
		}
	case 'X': // erase characters
		for i := m.cur; i < m.cur+m.arg(0, 1) && i < len(m.buf); i++ {
			m.buf[i] = ' '
		}
	case 'A', 'B', 'E', 'F', 'H', 'f', 'd': // another row
		if final == 'H' || final == 'f' || final == 'd' {
			m.emit(ms)
			if final != 'd' {
				m.cur = m.arg(1, 1) - 1
			}
			return
		}
		m.emit(ms)
	case 'J': // erase in display
		if m.arg(0, 0) >= 2 {
			m.emit(ms)
		}
	}
}

func (m *model) put(c rune) {
	if m.cur >= MaxLineRunes {
		return
	}
	for len(m.buf) < m.cur {
		m.buf = append(m.buf, ' ')
	}
	if m.cur < len(m.buf) {
		m.buf[m.cur] = c
	} else {
		m.buf = append(m.buf, c)
	}
	m.cur++
}

// emit keeps the current line, when it holds anything, and starts the
// next one at column 0.
func (m *model) emit(ms int64) {
	text := strings.TrimRightFunc(string(m.buf), unicode.IsSpace)
	m.buf, m.cur = m.buf[:0], 0
	if strings.TrimSpace(text) == "" {
		return
	}
	if m.clean != nil {
		text = m.clean(text)
	}
	if len(m.res.Lines) >= MaxLines || m.bytes+len(text) > MaxBytes {
		m.res.Truncated = true
		return
	}
	m.bytes += len(text)
	m.res.Lines = append(m.res.Lines, Line{AtMS: ms, Text: text})
}
