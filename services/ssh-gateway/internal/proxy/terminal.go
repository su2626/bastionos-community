// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// lineScreen follows the line being edited at a terminal, from what the
// terminal displays (EP-SSH-06, ADR-0025), to tell which command lines
// the user entered. Keystrokes are only used to know when the user typed
// and pressed Enter; the text comes from the display, so input that was
// not echoed (a password) is never seen.
//
// The model is one logical line: the rows it spans, a cursor, and the few
// controls line editors use (carriage return, backspace, tab, cursor moves,
// erase, insert and delete, VT100/xterm). Colors, titles and modes are
// skipped. While a full-screen program uses the alternate screen, nothing
// is followed.
//
// A line ends in one of two ways:
//   - Line editors that support bracketed paste (bash 5.1 and later, zsh,
//     fish) switch it on while they read a line and off when the user
//     accepts it. Once a channel has shown this, a command is the line
//     accepted with Enter, as the editor displayed it when it switched
//     bracketed paste off (a multi-line paste included); what other
//     programs read is not a command.
//   - Otherwise, a command is what the line displays at the first line
//     feed after the user pressed Enter. When the terminal answers Enter
//     without a line feed (the input was not echoed), the line is dropped.
//
// The prompt is what the line displayed when the user started typing.
type lineScreen struct {
	width int // columns; 0 when unknown (no wrapping)

	rows     [][]rune
	hard     []bool // the row ended with a line feed
	row, col int
	wrapnext bool // the cursor is past the last column (xterm "pending wrap")

	alt bool // a full-screen program uses the alternate screen

	// Line editors with bracketed paste.
	editorSeen bool
	editing    bool // the editor is reading a line
	drawn      bool // the editor displayed something since it started the line
	lastPrompt string

	// Input side.
	typing   bool   // the user typed on this line
	prompt   string // the line when they started; "" when they typed before it was displayed
	start    int    // position of the cursor then (without an editor)
	pending  bool   // Enter was pressed and the line has not ended yet
	answered bool   // something was displayed since Enter (without an editor)
	inPaste  bool   // the user's terminal is pasting (bracketed)
	inTail   []byte // last bytes of the input, to find paste markers

	// Type-ahead. Keys typed after an Enter the terminal has not answered
	// yet belong to the next line, not to the one being ended (ahead,
	// aheadEnter). Lines entered while a program other than the line
	// editor reads the terminal may stay in the target's input and be read
	// by the shell once the program ends: those displayed when Enter was
	// pressed are queued, those that were not (input without echo) are
	// counted in blind, so that the shell reading them is recorded.
	ahead      bool
	aheadEnter bool
	queued     []string
	blind      int

	// keys is the line as typed (printable keys, with backspace, Ctrl-U
	// and Ctrl-W applied), next to the line as displayed: when output
	// lands inside a line typed while a command ran (dash displays its
	// prompt after the keys typed ahead), policies check both.
	keys      keyLine
	aheadKeys keyLine
	keysEnded bool // Enter ended keys: the next key starts a line

	// Output may end a row while the user types (the messages of a login,
	// a background job): what was typed so far stays in the target's
	// input and starts the line Enter accepts. The line is then cut:
	// whole is all of it as typed, keys what was typed since the last cut,
	// and echoed says that the terminal displayed each part before its
	// cut. cutLine is the line Enter accepted, when it was cut.
	cut     bool
	echoed  bool
	whole   keyLine
	cutLine string
	// carried: the editor started a line that keys typed before it may
	// begin; the first key typed at it tells (settleCarried).
	carried bool

	// Parser state.
	state  int
	params []byte
	utf    []byte
}

const (
	maxLineCells   = 16384 // cells of a line, all rows together
	maxRowsNoWidth = 4     // rows of a line when the width is unknown
	maxParams      = 64
)

const (
	stGround = iota
	stEsc    // after ESC
	stEscInt // ESC followed by intermediate bytes
	stCSI    // ESC [
	stString // OSC, DCS, SOS, PM, APC: until BEL or ESC \
	stStrEsc // ESC inside a string
)

// Resize sets the terminal width (0: unknown).
func (t *lineScreen) Resize(cols int) {
	t.width = min(max(cols, 0), 10000)
	t.col = min(t.col, t.lastCol())
	t.wrapnext = false
	t.setRow(t.row)
	if n := t.maxRow() + 1; len(t.rows) > n {
		t.rows = t.rows[:n]
	}
	if n := t.maxRow() + 1; len(t.hard) > n {
		t.hard = t.hard[:n]
	}
}

// maxRow is the last row a line may use: rows times width stays within
// maxLineCells, so that no cursor move makes the model allocate more.
func (t *lineScreen) maxRow() int {
	if t.width == 0 {
		return maxRowsNoWidth - 1
	}
	return max(maxLineCells/t.width, 1) - 1
}

// setRow moves the cursor to row r, within the bounds.
func (t *lineScreen) setRow(r int) {
	t.row = min(max(r, 0), t.maxRow())
}

func (t *lineScreen) lastCol() int {
	if t.width == 0 {
		return maxLineCells/maxRowsNoWidth - 1
	}
	return t.width - 1
}

func (t *lineScreen) pos() int {
	if t.width == 0 {
		return t.col
	}
	p := t.row*t.width + t.col
	if t.wrapnext {
		p++
	}
	return p
}

// Input takes what the user sent.
func (t *lineScreen) Input(p []byte) {
	for _, b := range p {
		t.pasteMarker(b)
		if t.alt {
			continue
		}
		enter := (b == '\r' || b == '\n') && !t.inPaste
		if t.pending && !t.answered {
			// Typed ahead: the terminal has not answered Enter yet, and
			// still displays the line Enter ends. These keys start the
			// next line once this one ends.
			if !t.ahead {
				t.aheadKeys.reset()
			}
			t.ahead = true
			t.aheadEnter = t.aheadEnter || enter
			if !t.aheadEnter {
				t.aheadKeys.add(b)
			}
			continue
		}
		if b == 0x03 && t.editorSeen && t.editing {
			// Ctrl-C at the line editor: what was typed ahead was read.
			t.queued, t.blind = t.queued[:0], 0
		}
		if !t.editorSeen && t.pending && t.answered && !enter {
			// Enter got an answer without a line feed (the input was not
			// echoed, as for a password): a new line is being typed.
			t.pending, t.typing = false, false
		}
		if !t.editorSeen && (b == 0x03 || b == 0x1c) {
			// Ctrl-C, Ctrl-\: the terminal drops the line being typed.
			t.typing, t.cut = false, false
			continue
		}
		if t.carried && !enter {
			t.settleCarried()
		}
		if !t.typing {
			t.typing, t.start, t.prompt = true, t.pos(), ""
			if !t.editorSeen || t.drawn {
				t.prompt = t.text()
			}
			t.keys.reset()
		}
		if !enter {
			if t.keysEnded {
				// A program read the line before: these keys are another
				// line, checked apart.
				t.keys.reset()
			}
			t.keys.add(b)
			if t.cut {
				t.whole.add(b)
			}
		}
		t.keysEnded = enter
		if enter {
			t.cutLine = ""
			if !t.editing && !t.pending {
				// Another program reads the line, or the target keeps it
				// for the shell.
				line, ok := t.programLine()
				if t.cut {
					line, ok = t.cutProgramLine()
					t.cutLine = line
				}
				switch {
				case !ok:
					t.blind = min(t.blind+1, maxQueued)
				case t.editorSeen:
					t.queue(line)
				}
			}
			t.cut = false
			t.pending, t.answered = true, false
		}
	}
}

// maxQueued bounds the lines followed in the target's input.
const maxQueued = 16

func (t *lineScreen) queue(line string) {
	if len(t.queued) == maxQueued {
		t.queued = append(t.queued[:0], t.queued[1:]...)
	}
	t.queued = append(t.queued, line)
}

// resume starts the line typed ahead, once the line before it ended.
func (t *lineScreen) resume() {
	if !t.ahead {
		return
	}
	t.typing, t.prompt, t.start = true, "", t.pos()
	t.pending, t.answered = t.aheadEnter, false
	t.ahead, t.aheadEnter = false, false
	t.keys, t.aheadKeys = t.aheadKeys, keyLine{}
	t.keysEnded = false
}

// cutRow notes that a row ends while the user types a line.
func (t *lineScreen) cutRow() {
	if !t.typing || (len(t.keys.b) == 0 && !t.keys.odd) {
		return
	}
	shown, _ := t.programLine()
	keys := t.keys.String()
	if !t.cut {
		t.cut, t.echoed = true, strings.HasPrefix(shown, keys)
		t.whole = keyLine{b: slices.Clone(t.keys.b), esc: t.keys.esc, odd: t.keys.odd}
	} else {
		t.echoed = t.echoed && strings.Contains(shown, keys)
	}
	t.keysEnded = false
}

// cutProgramLine is programLine for a line that was cut: the whole line
// when the terminal displayed it, in one piece or in each part, otherwise
// what the line displays since the user typed after the cut. Keys that
// were not displayed (a password) are never returned.
func (t *lineScreen) cutProgramLine() (string, bool) {
	if whole := t.whole.String(); whole != "" && !t.whole.odd {
		full, last := t.text(), ""
		if t.typing {
			last = t.keys.String()
		}
		if strings.HasSuffix(full, whole) || (t.echoed && strings.HasSuffix(full, last)) {
			return whole, true
		}
	}
	if !t.typing {
		return "", false
	}
	return t.programLine()
}

// settleCarried tells, when the user types at a line editor for the first
// time, whether keys typed before it began its line: if none of them is
// displayed at the end of the line, another program read them, and what
// is displayed is the prompt.
func (t *lineScreen) settleCarried() {
	t.carried = false
	if !t.editing || !t.drawn || t.keys.odd {
		return
	}
	full, keys := t.text(), t.keys.String()
	for i := 1; i <= len(keys); i++ {
		if strings.HasSuffix(full, keys[:i]) {
			return
		}
	}
	t.prompt, t.start = full, t.pos()
	t.keys.reset()
}

// Whole is all that the user typed of a line that was cut, "" when the
// line was not.
func (t *lineScreen) Whole() string {
	if !t.cut {
		return ""
	}
	return t.whole.String()
}

// Keys is the line being entered as the user typed it.
func (t *lineScreen) Keys() string {
	if t.cut {
		if line, _ := t.cutProgramLine(); line == t.whole.String() {
			return line
		}
		if !t.typing {
			return ""
		}
	}
	return t.keys.String()
}

// keyLine follows the printable keys of a line.
type keyLine struct {
	b   []byte
	esc int // 0, 1 after ESC, 2 inside a control sequence
	// odd: other controls were typed (a recalled line, completion, a
	// cursor move): the line may hold what was not typed.
	odd bool
}

func (k *keyLine) reset() { k.b, k.esc, k.odd = k.b[:0], 0, false }

func (k *keyLine) add(c byte) {
	switch k.esc {
	case 1:
		k.esc = 0
		if c == '[' || c == 'O' {
			k.esc = 2
		}
		return
	case 2:
		if c >= 0x40 && c <= 0x7e {
			k.esc = 0
		}
		return
	}
	switch {
	case c == 0x1b:
		k.esc, k.odd = 1, true
	case c == 0x7f || c == '\b':
		for len(k.b) > 0 {
			last := k.b[len(k.b)-1]
			k.b = k.b[:len(k.b)-1]
			if utf8.RuneStart(last) {
				break
			}
		}
	case c == 0x15: // Ctrl-U
		k.b = k.b[:0]
	case c == 0x17: // Ctrl-W
		s := strings.TrimRight(string(k.b), " ")
		k.b = k.b[:strings.LastIndex(s, " ")+1]
	case c >= 0x20 || c == '\t':
		if len(k.b) < maxLineCells {
			if c == '\t' {
				c, k.odd = ' ', true
			}
			k.b = append(k.b, c)
		}
	case c == 0x03, c == 0x04, c == 0x1a, c == 0x1c:
		// Ctrl-C, Ctrl-D, Ctrl-Z, Ctrl-\ add nothing to a line.
	default:
		k.odd = true
	}
}

func (k *keyLine) String() string {
	return strings.TrimSpace(strings.ToValidUTF8(string(k.b), "\uFFFD"))
}

// Unanswered reports whether Enter was pressed and the terminal displayed
// nothing since: what is typed now is typed ahead.
func (t *lineScreen) Unanswered() bool { return t.pending && !t.answered }

// Unseen reports whether the line Enter would accept now cannot be read
// from the display: it was typed ahead of a line that has not ended.
func (t *lineScreen) Unseen() bool { return t.ahead }

// pasteMarker follows ESC [ 200 ~ and ESC [ 201 ~ in the input: Enter
// inside a bracketed paste does not accept the line. A paste is one only
// when the target reads a line in bracketed paste mode (it sent
// CSI ? 2004 h), and so holds the pasted lines until the paste ends. To
// any other target ESC [ 200 ~ is plain input and each Enter runs a line:
// the user's marker alone must not turn off the checks and the records
// of the lines that follow (PT3-SSH-01).
func (t *lineScreen) pasteMarker(b byte) {
	if len(t.inTail) == 6 {
		copy(t.inTail, t.inTail[1:])
		t.inTail = t.inTail[:5]
	}
	t.inTail = append(t.inTail, b)
	switch string(t.inTail) {
	case "\x1b[200~":
		t.inPaste = t.editorSeen && t.editing
	case "\x1b[201~":
		t.inPaste = false
	}
}

// Output takes what the terminal displayed and returns the command lines
// that it ended.
func (t *lineScreen) Output(p []byte) []string {
	var lines []string
	if t.pending && len(p) > 0 {
		t.answered = true
	}
	for len(p) > 0 {
		b := p[0]
		switch t.state {
		case stGround:
			switch {
			case b >= 0x80 || len(t.utf) > 0:
				if b < 0x80 {
					// An unfinished character: show it as invalid, then
					// take b again.
					t.utf = t.utf[:0]
					t.put(utf8.RuneError)
					continue
				}
				t.utf = append(t.utf, b)
				if utf8.FullRune(t.utf) {
					r, _ := utf8.DecodeRune(t.utf)
					t.utf = t.utf[:0]
					t.put(r)
				}
			case b == 0x1b:
				t.state = stEsc
			case b == '\n', b == 0x0b, b == 0x0c:
				if line, ok := t.feed(); ok {
					lines = append(lines, line)
				}
			case b == '\r':
				t.col, t.wrapnext = 0, false
			case b == '\b':
				if t.wrapnext {
					t.wrapnext = false
				} else if t.col > 0 {
					t.col--
				}
			case b == '\t':
				t.col, t.wrapnext = min((t.col/8+1)*8, t.lastCol()), false
			case b >= 0x20 && b < 0x7f:
				t.put(rune(b))
			}
		case stEsc:
			switch {
			case b == '[':
				t.state, t.params = stCSI, t.params[:0]
			case b == ']', b == 'P', b == 'X', b == '^', b == '_':
				t.state = stString
			case b >= 0x20 && b <= 0x2f:
				t.state = stEscInt
			case b == 'c': // full reset
				t.state, t.alt = stGround, false
				t.clear()
			default:
				t.state = stGround
			}
		case stEscInt:
			if b < 0x20 || b > 0x2f {
				t.state = stGround
			}
		case stCSI:
			switch {
			case b >= 0x40 && b <= 0x7e:
				t.state = stGround
				if line, ok := t.csi(b); ok {
					lines = append(lines, line)
				}
			case b >= 0x20 && b <= 0x3f:
				if len(t.params) < maxParams {
					t.params = append(t.params, b)
				}
			default: // a control inside a sequence aborts it: take b again
				t.state = stGround
				continue
			}
		case stString:
			switch b {
			case 0x07:
				t.state = stGround
			case 0x1b:
				t.state = stStrEsc
			}
		case stStrEsc:
			t.state = stString
			if b == '\\' {
				t.state = stGround
			}
		}
		p = p[1:]
	}
	return lines
}

// feed moves to the next row on a line feed. Without a line editor, it
// ends the line.
func (t *lineScreen) feed() (string, bool) {
	if t.alt {
		return "", false
	}
	if t.editing {
		t.mark()
		for len(t.hard) <= t.row {
			t.hard = append(t.hard, false)
		}
		t.hard[t.row] = true
		t.setRow(t.row + 1)
		t.wrapnext = false
		return "", false
	}
	var line string
	ok := false
	if !t.editorSeen && t.pending && t.typing {
		line = strings.TrimSpace(strings.TrimPrefix(t.text(), t.prompt))
		if t.prompt == "" {
			line = t.textFrom(t.start)
		}
		if t.cutLine != "" {
			line = t.cutLine
		}
		ok = line != ""
	}
	if !t.pending {
		t.cutRow()
	}
	t.pending, t.typing, t.cutLine = false, false, ""
	t.clear()
	t.resume()
	return line, ok
}

// accept ends the line when the editor stops reading it.
func (t *lineScreen) accept() (string, bool) {
	if !t.editing {
		return "", false
	}
	t.editing = false
	defer func() {
		t.pending, t.typing, t.drawn = false, false, false
		t.cut, t.carried = false, false
		t.resume()
	}()
	if !t.pending || !t.typing {
		// The editor accepted a line the user did not enter at it: one
		// typed while another program read the terminal, which the shell
		// reads now. It runs: it is recorded.
		line, _ := t.editorLine()
		if line == "" {
			return "", false
		}
		if i := slices.Index(t.queued, line); i >= 0 {
			t.queued = append(t.queued[:0], t.queued[i+1:]...)
			return line, true
		}
		if t.blind > 0 {
			t.blind--
			return line, true
		}
		return "", false
	}
	line, _ := t.editorLine()
	if t.prompt != "" {
		t.lastPrompt = t.prompt
	}
	// The user entered a line at the editor: what was typed before it was
	// read.
	t.queued, t.blind = t.queued[:0], 0
	return line, line != ""
}

// editorLine is the line the editor displays, without its prompt, and
// whether the prompt was guessed: the user typed before it was displayed
// and it is not the previous line's.
func (t *lineScreen) editorLine() (string, bool) {
	full := t.text()
	prompt := t.prompt
	if prompt == "" || !strings.HasPrefix(full, prompt) {
		prompt = t.lastPrompt
	}
	guessed := t.prompt == "" && (prompt == "" || !strings.HasPrefix(full, prompt))
	if keys := t.keys.String(); guessed && t.typing && !t.keys.odd && keys != "" && strings.HasSuffix(full, keys) {
		return keys, false // the prompt is what precedes the keys
	}
	return strings.TrimSpace(strings.TrimPrefix(full, prompt)), guessed
}

// programLine is what the line displays since the user started typing,
// without a line editor.
func (t *lineScreen) programLine() (string, bool) {
	line := strings.TrimSpace(strings.TrimPrefix(t.text(), t.prompt))
	if t.prompt == "" {
		line = strings.TrimSpace(t.textFrom(t.start))
	}
	return line, line != ""
}

// Candidate is the command line Enter would accept now, as displayed, and
// whether Enter would accept one: a line editor reading a line the user
// typed or recalled, or, without an editor, a line the user typed. It
// changes nothing. Command policies check it before Enter reaches the
// target (ADR-0034).
func (t *lineScreen) Candidate() (string, bool) {
	line, ok, _ := t.candidate()
	return line, ok
}

// Guessed reports whether the prompt of the candidate line was guessed:
// the line may begin with a prompt the gateway did not see apart from it.
func (t *lineScreen) Guessed() bool {
	_, _, g := t.candidate()
	return g
}

func (t *lineScreen) candidate() (string, bool, bool) {
	if t.alt || t.inPaste || (!t.typing && !t.cut) || t.ahead {
		return "", false, false
	}
	if t.editorSeen {
		if !t.editing {
			return "", false, false // another program reads the line
		}
		line, guessed := t.editorLine()
		return line, line != "", guessed
	}
	if t.pending {
		return "", false, false // Enter was pressed and the line has not ended
	}
	line, ok := t.programLine()
	if t.cut {
		line, ok = t.cutProgramLine()
	}
	return line, ok, false
}

// Typeahead is the line Enter would end now while another program than
// the line editor reads the terminal, as displayed: that program reads
// it, or the target keeps it and the shell reads it once the program
// ends. Command policies check it too.
func (t *lineScreen) Typeahead() (string, bool) {
	if t.alt || t.inPaste || (!t.typing && !t.cut) || t.ahead || !t.editorSeen || t.editing || t.pending {
		return "", false
	}
	if t.cut {
		return t.cutProgramLine()
	}
	return t.programLine()
}

// Unechoed is the line Enter would end now, as typed, when the terminal
// displays nothing of it (echo is off: after `stty -echo`, or a password
// prompt), and whether a line editor reads it: then it is a command line
// for sure. Otherwise a program or a shell without a line editor reads
// it, and nothing tells a command from a password. Command policies
// check it; being very often a password, it is never recorded.
func (t *lineScreen) Unechoed() (keys string, prompt, ok bool) {
	if t.alt || t.inPaste || (!t.typing && !t.cut) || t.ahead || t.keysEnded {
		return "", false, false
	}
	if _, shown, _ := t.candidate(); shown {
		return "", false, false
	}
	if _, shown := t.Typeahead(); shown {
		return "", false, false
	}
	keys = t.keys.String()
	if t.cut {
		keys = t.whole.String()
	}
	return keys, t.editorSeen && t.editing, keys != ""
}

// Editing reports whether a line editor reads the line now.
func (t *lineScreen) Editing() bool { return t.editorSeen && t.editing }

// Drop forgets the line being typed: the gateway cleared it on the
// target. The next keystroke starts a new line, whose prompt is what is
// displayed then.
func (t *lineScreen) Drop() {
	t.typing, t.pending = false, false
	t.ahead, t.aheadEnter = false, false
	t.cut, t.carried = false, false
}

// Editor reports whether a line editor with bracketed paste was seen.
func (t *lineScreen) Editor() bool { return t.editorSeen }

func (t *lineScreen) clear() {
	t.rows, t.hard, t.row, t.col, t.wrapnext = t.rows[:0], t.hard[:0], 0, 0, false
}

// mark makes sure the cursor's row exists.
func (t *lineScreen) mark() {
	for len(t.rows) <= t.row {
		t.rows = append(t.rows, nil)
	}
}

// put displays r at the cursor.
func (t *lineScreen) put(r rune) {
	if t.alt {
		return
	}
	if t.editing {
		t.drawn = true
	}
	if t.wrapnext {
		if t.row >= t.maxRow() {
			return // the line is too long: the rest is dropped
		}
		t.row, t.col, t.wrapnext = t.row+1, 0, false
	}
	t.mark()
	line := t.rows[t.row]
	for len(line) < t.col {
		line = append(line, ' ')
	}
	if t.col < len(line) {
		line[t.col] = r
	} else if len(line) < maxLineCells {
		line = append(line, r)
	}
	t.rows[t.row] = line
	if t.col >= t.lastCol() {
		t.wrapnext = t.width > 0
		return
	}
	t.col++
}

// text is the logical line, without surrounding spaces: wrapped rows are
// joined, rows ended by a line feed end with a newline.
func (t *lineScreen) text() string {
	var b strings.Builder
	for i, r := range t.rows {
		hard := i < len(t.hard) && t.hard[i]
		s := string(r)
		switch {
		case hard:
			b.WriteString(strings.TrimRight(s, " "))
			b.WriteByte('\n')
		case t.width > 0 && i < len(t.rows)-1:
			b.WriteString(s)
			b.WriteString(strings.Repeat(" ", max(t.width-len(r), 0)))
		default:
			b.WriteString(s)
		}
	}
	return strings.TrimSpace(b.String())
}

// textFrom is the logical line from cell position from (no line feeds:
// used without a line editor).
func (t *lineScreen) textFrom(from int) string {
	var b strings.Builder
	n := 0
	for i, r := range t.rows {
		cells := len(r)
		if t.width > 0 && i < len(t.rows)-1 {
			cells = t.width
		}
		for c := 0; c < cells; c++ {
			if n >= from {
				if c < len(r) {
					b.WriteRune(r[c])
				} else {
					b.WriteByte(' ')
				}
			}
			n++
		}
	}
	return strings.TrimSpace(b.String())
}

// csi applies a control sequence ESC [ params final.
func (t *lineScreen) csi(final byte) (string, bool) {
	private := len(t.params) > 0 && t.params[0] == '?'
	if private {
		if final != 'h' && final != 'l' {
			return "", false
		}
		on := final == 'h'
		for _, p := range t.args(1) {
			switch p {
			case 47, 1047, 1049:
				t.alt = on
				t.clear()
			case 2004: // bracketed paste: a line editor starts or ends a line
				if t.alt {
					continue
				}
				if !on {
					t.inPaste = false
					return t.accept()
				}
				// Keys typed while no editor read, without Enter, are
				// still in the target's input: the editor reads them as
				// the start of its line, after a prompt displayed later.
				if t.cut {
					t.keys, t.whole = t.whole, keyLine{}
					t.typing, t.cut = true, false
				}
				keep := t.typing && !t.pending
				t.carried = keep
				t.editorSeen, t.editing, t.drawn = true, true, false
				t.pending, t.typing = false, keep
				if keep {
					t.prompt = ""
				}
				t.clear()
			}
		}
		return "", false
	}
	if t.alt {
		return "", false
	}
	n := 1
	if a := t.args(0); len(a) > 0 && a[0] > 0 {
		n = a[0]
	}
	switch final {
	case 'A': // cursor up
		t.setRow(t.row - n)
		t.wrapnext = false
	case 'B': // cursor down
		t.setRow(t.row + n)
		t.wrapnext = false
	case 'C': // cursor forward
		t.col, t.wrapnext = min(t.col+n, t.lastCol()), false
	case 'D': // cursor back
		t.col, t.wrapnext = max(t.col-n, 0), false
	case 'G', '`': // cursor to column
		t.col, t.wrapnext = min(n-1, t.lastCol()), false
	case 'E': // next line
		t.setRow(t.row + n)
		t.col, t.wrapnext = 0, false
	case 'F': // previous line
		t.setRow(t.row - n)
		t.col, t.wrapnext = 0, false
	case 'H', 'f': // cursor position: the screen is being redrawn
		t.clear()
	case 'J': // erase display
		mode := 0
		if a := t.args(0); len(a) > 0 {
			mode = a[0]
		}
		if mode == 0 {
			t.eraseLine(0)
			if t.row+1 < len(t.rows) {
				t.rows = t.rows[:t.row+1]
			}
		} else {
			row, col := t.row, t.col
			t.clear()
			t.row, t.col = row, col
		}
	case 'K': // erase in line
		mode := 0
		if a := t.args(0); len(a) > 0 {
			mode = a[0]
		}
		t.eraseLine(mode)
	case 'P': // delete characters
		if line := t.cur(); t.col < len(line) {
			t.rows[t.row] = append(line[:t.col], line[min(t.col+n, len(line)):]...)
		}
	case '@': // insert blanks
		if line := t.cur(); t.col < len(line) {
			ins := make([]rune, min(n, maxLineCells))
			for i := range ins {
				ins[i] = ' '
			}
			line = append(line[:t.col], append(ins, line[t.col:]...)...)
			if t.width > 0 && len(line) > t.width {
				line = line[:t.width]
			}
			if len(line) > maxLineCells {
				line = line[:maxLineCells]
			}
			t.rows[t.row] = line
		}
	case 'X': // erase characters
		if line := t.cur(); t.col < len(line) {
			for i := t.col; i < len(line) && i < t.col+n; i++ {
				line[i] = ' '
			}
		}
	}
	return "", false
}

// cur is the cursor's row, or nil.
func (t *lineScreen) cur() []rune {
	if t.row < len(t.rows) {
		return t.rows[t.row]
	}
	return nil
}

func (t *lineScreen) eraseLine(mode int) {
	line := t.cur()
	switch mode {
	case 0:
		if t.col < len(line) {
			t.rows[t.row] = line[:t.col]
		}
	case 1:
		for i := 0; i <= t.col && i < len(line); i++ {
			line[i] = ' '
		}
	case 2:
		if line != nil {
			t.rows[t.row] = line[:0]
		}
	}
}

// args parses the numeric parameters of a control sequence from offset.
func (t *lineScreen) args(from int) []int {
	var out []int
	n, have := 0, false
	for _, b := range t.params[min(from, len(t.params)):] {
		switch {
		case b >= '0' && b <= '9':
			n = min(n*10+int(b-'0'), 100000)
			have = true
		case b == ';':
			out = append(out, n)
			n, have = 0, false
		default:
			return out
		}
	}
	if have || len(out) > 0 {
		out = append(out, n)
	}
	return out
}
