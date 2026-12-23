// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/cmdpolicy"
)

// Command records (EP-SSH-06, ADR-0025). The gateway reports what a
// session channel runs: the command of an "exec" request, exactly, and on
// a terminal each command line the user entered, as the terminal displayed
// it (terminal.go). The command of an "exec" is reported before it is sent
// to the target; a terminal line when the user presses Enter, before Enter
// reaches the target (ADR-0097), and again when the line ends if the
// display then shows another line than the one reported. A report that
// cannot be made ends the channel: the line is not run. The command's exit
// status is reported when the target sends it.
//
// These records say what was observable at the gateway. They are not a
// control: shells, aliases, scripts and programs run what they like, and
// the session recording keeps what the terminal displayed.
//
// Command policies (EP-CMD-01, ADR-0034) are checked on the same view:
// the command of an "exec" before it is sent to the target, and a
// terminal line when the user presses Enter, before Enter reaches the
// target. A refused line is cleared on the target and never runs; the
// user is told which policy refused it.

// Sources of a command.
const (
	SourceExec     = "exec"     // the command of the channel
	SourceTerminal = "terminal" // a line entered at the terminal
)

// maxCommandBytes bounds a reported command.
const maxCommandBytes = 4096

// CommandItem is one command reported to the control plane. The exit
// status is reported later with the same ID.
type CommandItem struct {
	ID         string     `json:"id"`
	Channel    int        `json:"channel"`
	Source     string     `json:"source"`
	Command    string     `json:"command"`
	Redacted   bool       `json:"redacted,omitempty"`
	Truncated  bool       `json:"truncated,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	ExitStatus *int       `json:"exit_status,omitempty"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
	// Policy is the command policy that matched (ADR-0034).
	Policy *PolicyRef `json:"policy,omitempty"`
	// TypedBy are the invitees who typed in the line (ADR-0037).
	TypedBy []string `json:"typed_by,omitempty"`
	// ReviewID is the review a review policy held the command for
	// (ADR-0076).
	ReviewID string `json:"review_id,omitempty"`
	// Broadcast is the broadcast the web terminal was in when the line
	// was reported (ADR-0148): what the user typed in one terminal was
	// sent to others of the same group too, each under its own checks.
	Broadcast string `json:"broadcast,omitempty"`
}

// PolicyRef names the command policy that decided a command.
type PolicyRef struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version"`
	Action  string `json:"action"`
}

func policyRef(v *cmdpolicy.Verdict) *PolicyRef {
	if v == nil {
		return nil
	}
	return &PolicyRef{ID: v.Rule.ID, Name: v.Rule.Name, Version: v.Rule.Version, Action: v.Rule.Action}
}

var errCommandReport = errors.New("command record failed")

// deniedError is a command a policy refused; reason, when set, says why
// (a review that did not approve it).
type deniedError struct{ policy, reason string }

func (e *deniedError) Error() string {
	if e.reason != "" {
		return e.reason
	}
	return fmt.Sprintf("command refused by the BastionOS policy %q", e.policy)
}

// Settling: before checking a line, the gateway waits until the terminal
// has displayed what was typed (its echo), so that the check reads the
// line as the target will run it: until something was displayed since the
// last keystroke and nothing more for a quiet time, at most settleMax.
// The quiet time is twice the longest of the last echo delays (from keys
// to the next display), at least settleQuiet: output that is not the
// echo, arriving before it (a background job's), cannot end the wait
// before the echo arrives.
//
// Keys typed after Enter, in the same write or a later one, wait once
// for its answer: until the terminal displayed something since Enter (at
// most answerMax), then until the display settles. Until then the display
// still shows the line Enter ends, and the next line could not be read
// from it.
const (
	settleQuiet = 20 * time.Millisecond
	settleMax   = 500 * time.Millisecond
	settleStep  = 5 * time.Millisecond
	answerMax   = 2 * time.Second
	// echoMax: a longer delay is not an echo (input without echo, then
	// the program's output).
	echoMax = 250 * time.Millisecond
)

// commandLog follows what one session channel runs.
type commandLog struct {
	channel int
	report  func(CommandItem) error

	// policy is checked on each command; nil or empty: none applies.
	policy *cmdpolicy.Set
	// notify tells the user why a command was refused, on their terminal
	// or their stderr.
	notify func(msg string)
	// notifyExec, when set, tells the user about the channel's command
	// instead.
	notifyExec func(msg string)
	// hold asks for a review of a command a review policy matched and
	// waits for its end (ADR-0076); nil: such commands are refused.
	hold func(CommandItem) (ReviewState, error)
	// warn logs what the user is not told.
	warn func(msg string, args ...any)

	mu       sync.Mutex
	terminal bool // a terminal was asked for: lines are followed
	screen   lineScreen
	exec     *CommandItem // the channel's command, until its exit status
	// verdict is what the policies said about the line Enter accepted,
	// until the line is reported; review is the review that approved it.
	verdict *cmdpolicy.Verdict
	review  string
	// early is the line reported when Enter accepted it (ADR-0097), until
	// the line ends; the same line is not reported again.
	early   string
	lastIn  time.Time // when the last keystrokes were passed on
	lastOut time.Time // when the terminal last displayed something
	// opened: the user entered a line since the channel opened.
	opened bool
	// queued are the verdicts and approving reviews of lines entered
	// while another program read the terminal, until the shell runs them
	// (at most maxQueued).
	queued []queuedLine
	// afterEnter: Enter was passed on and no key waited for its answer.
	afterEnter bool
	// inSince is when keys were first passed on since the terminal last
	// displayed something; echoes are the last delays until it did.
	inSince time.Time
	echoes  [8]time.Duration
	echoAt  int
	// guests are the invitees who typed since the last line was reported
	// (ADR-0037); the next line reported names them.
	guests []string

	// typing serializes what the user and invitees with control type.
	typing sync.Mutex

	// broadcast is the broadcast group the web terminal is in (ADR-0148),
	// nil when it is in none.
	broadcast atomic.Pointer[uuid.UUID]
}

// Broadcast records the broadcast group the web terminal joined, or that
// it left one ("" ). It reports whether group was understood.
func (l *commandLog) Broadcast(group string) bool {
	if group == "" {
		l.broadcast.Store(nil)
		return true
	}
	id, err := uuid.Parse(group)
	if err != nil || id == uuid.Nil {
		return false
	}
	l.broadcast.Store(&id)
	return true
}

func newCommandLog(channel int, report func(CommandItem) error, policy *cmdpolicy.Set) *commandLog {
	return &commandLog{channel: channel, report: report, policy: policy}
}

// enforcing reports whether policies are checked.
func (l *commandLog) enforcing() bool {
	return l != nil && !l.policy.Empty()
}

// RefusesShellWithoutTerminal reports whether a shell without a terminal
// is refused: its commands cannot be seen, and a policy denies some.
func (l *commandLog) RefusesShellWithoutTerminal() bool {
	if l == nil || !l.policy.Denies() {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.terminal
}

// Terminal starts following lines on a terminal of cols columns.
func (l *commandLog) Terminal(cols uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.terminal = true
	l.screen.Resize(clampSize(cols))
}

// Resize follows a change of the terminal's width.
func (l *commandLog) Resize(cols uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.screen.Resize(clampSize(cols))
}

func (l *commandLog) item(source, command string, v *cmdpolicy.Verdict) CommandItem {
	text, redacted := redactCommand(strings.ToValidUTF8(strings.ReplaceAll(command, "\x00", ""), "\uFFFD"))
	text, truncated := truncateUTF8(text, maxCommandBytes)
	it := CommandItem{ID: uuid.Must(uuid.NewV7()).String(), Channel: l.channel, Source: source, Command: text,
		Redacted: redacted, Truncated: truncated, StartedAt: time.Now().UTC(), Policy: policyRef(v)}
	if g := l.broadcast.Load(); g != nil {
		it.Broadcast = g.String()
	}
	return it
}

// Exec checks the channel's command and reports it before it runs. A
// command a policy refuses is reported and returned as *deniedError.
func (l *commandLog) Exec(command string) error {
	if strings.TrimSpace(command) == "" {
		return nil // nothing to record: lines are followed if there is a terminal
	}
	v := l.policy.Check(command, cmdpolicy.Shell)
	it := l.item(SourceExec, command, v)
	var refusal string
	if v.Action() == cmdpolicy.ActionReview {
		it.ReviewID, _, refusal = l.reviewed(it, v, l.execNotify())
	}
	if err := l.report(it); err != nil {
		return err
	}
	if v.Action() == cmdpolicy.ActionDeny || refusal != "" {
		return &deniedError{policy: v.Rule.Name, reason: refusal}
	}
	l.mu.Lock()
	l.exec = &it
	l.mu.Unlock()
	return nil
}

func (l *commandLog) execNotify() func(string) {
	if l.notifyExec != nil {
		return l.notifyExec
	}
	return l.notify
}

// Exit reports the exit status of the channel's command.
func (l *commandLog) Exit(status uint32) error {
	l.mu.Lock()
	it := l.exec
	l.exec = nil
	l.mu.Unlock()
	if it == nil {
		return nil
	}
	s := int(min(status, 255))
	now := time.Now().UTC()
	it.ExitStatus, it.EndedAt = &s, &now
	return l.report(*it)
}

// Input follows what the user typed.
func (l *commandLog) Input(p []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.terminal {
		l.screen.Input(p)
	}
	l.lastIn = time.Now()
	if l.inSince.IsZero() {
		l.inSince = l.lastIn
	}
}

// quiet is how long the display stays quiet once it answered keys.
// l.mu is held.
func (l *commandLog) quiet() time.Duration {
	q := settleQuiet
	for _, d := range l.echoes {
		q = max(q, 2*d)
	}
	return min(q, settleMax)
}

// settle waits until the terminal displayed something since the last
// keystrokes and then stayed quiet for settleQuiet, at most settleMax.
func (l *commandLog) settle() {
	deadline := time.Now().Add(settleMax)
	for {
		l.mu.Lock()
		in, out, quiet := l.lastIn, l.lastOut, l.quiet()
		l.mu.Unlock()
		now := time.Now()
		if (out.After(in) && now.Sub(out) >= quiet) || now.After(deadline) {
			return
		}
		time.Sleep(settleStep)
	}
}

// opening waits, for the first line entered on the channel, until the
// terminal displayed it, at most settleMax: the messages of the login may
// come before its echo, and settle takes them for it.
func (l *commandLog) opening() {
	deadline := time.Now().Add(settleMax)
	for {
		l.mu.Lock()
		_, shown := l.screen.Candidate()
		done := l.opened || shown || l.screen.Keys() == ""
		if done || time.Now().After(deadline) {
			l.opened = true
			l.mu.Unlock()
			return
		}
		l.mu.Unlock()
		time.Sleep(settleStep)
	}
}

// answer waits, once per Enter, until the terminal answered the last
// Enter passed on, at most answerMax, then until the display settles.
func (l *commandLog) answer() {
	l.mu.Lock()
	wait := l.terminal && l.afterEnter
	l.afterEnter = false
	l.mu.Unlock()
	if !wait {
		return
	}
	deadline := time.Now().Add(answerMax)
	for time.Now().Before(deadline) {
		l.mu.Lock()
		unanswered := l.screen.Unanswered()
		l.mu.Unlock()
		if !unanswered {
			break
		}
		time.Sleep(settleStep)
	}
	l.settle()
}

// send passes p on to the target, following it.
func (l *commandLog) send(dst io.Writer, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	l.Input(p)
	if bytesHasEnter(p) {
		l.mu.Lock()
		l.afterEnter = true
		l.mu.Unlock()
	}
	_, err := dst.Write(p)
	return err
}

func bytesHasEnter(p []byte) bool {
	return slices.Contains(p, '\r') || slices.Contains(p, '\n')
}

// Typed passes what the user typed on to the target. With policies, each
// Enter that would accept a command line waits until the line is
// displayed, and the line is checked first: a refused line is reported,
// cleared on the target with Ctrl-C (a line editor) or Ctrl-U (the
// terminal's own line editing), the user is told, and the rest of p is
// dropped. Keystrokes after an accepted Enter wait for its answer, so
// that the next line is read from a settled display.
func (l *commandLog) Typed(dst io.Writer, p []byte) error {
	return l.TypedBy(dst, p, "", nil)
}

// TypedBy is Typed for keys of guest, an invitee with control of a shared
// connection, or of the user when guest is empty. Keys of several people
// are passed on one write at a time. An invitee's keys are passed while
// may allows it, asked again before each part, and line by line even
// without policies, so that each line they typed in names them.
func (l *commandLog) TypedBy(dst io.Writer, p []byte, guest string, may func() bool) error {
	l.typing.Lock()
	defer l.typing.Unlock()
	return l.typed(dst, p, guest, may)
}

// from records that guest typed in the line being entered.
func (l *commandLog) from(guest string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !slices.Contains(l.guests, guest) && len(l.guests) < maxTypedBy {
		l.guests = append(l.guests, guest)
	}
}

// maxTypedBy is the most invitees a command names.
const maxTypedBy = 16

// takeGuests returns the invitees who typed since the last report and
// starts again. l.mu is held.
func (l *commandLog) takeGuests() []string {
	g := l.guests
	l.guests = nil
	return g
}

func (l *commandLog) typed(dst io.Writer, p []byte, guest string, may func() bool) error {
	send := func(p []byte) error {
		if len(p) == 0 {
			return nil
		}
		if may != nil && !may() {
			return errControlWithdrawn
		}
		if guest != "" {
			l.from(guest)
		}
		return l.send(dst, p)
	}
	enforcing := l.enforcing()
	l.mu.Lock()
	terminal := l.terminal
	l.mu.Unlock()
	if !enforcing && guest == "" && !terminal {
		return send(p)
	}
	seg := 0
	for i, b := range p {
		if b != '\r' && b != '\n' {
			continue
		}
		l.answer() // the keys before this Enter wait for the last one's answer
		if err := send(p[seg:i]); err != nil {
			return err
		}
		seg = i
		l.mu.Lock()
		check := l.terminal && !l.screen.inPaste && !l.screen.alt
		l.mu.Unlock()
		if !check {
			continue // Enter inside a paste is text; it goes with the next part
		}
		l.settle()
		l.opening()
		l.mu.Lock()
		line, ok := l.screen.Candidate()
		guessed := ok && l.screen.Guessed()
		ahead, aok := l.screen.Typeahead()
		keys := l.screen.Keys()
		whole := l.screen.Whole()
		unseen := l.screen.Unseen()
		blind, prompt, bok := l.screen.Unechoed()
		editor := l.screen.Editing()
		l.verdict, l.review = nil, ""
		l.mu.Unlock()
		if unseen && enforcing {
			// Typed ahead of a line the terminal has not ended: the line
			// cannot be read, so it cannot be checked. It is not run.
			return l.unseen(dst)
		}
		if (ok || aok) && whole != "" && whole != keys && enforcing {
			// Output landed while the line was typed, and the display no
			// longer shows all of it. What was typed before may have been
			// read by a program, or be a password: it is checked as a line
			// typed without echo.
			if v, reason := l.checkUnechoed(whole, false); v != nil {
				return l.refuse(dst, unechoedLine, v, editor, "", reason)
			}
		}
		if aok && enforcing {
			// Entered while another program reads the terminal: checked,
			// since the shell may read it once the program ends; recorded
			// if it does (lineScreen.accept).
			v := l.check(ahead, false, keys)
			review := ""
			switch v.Action() {
			case cmdpolicy.ActionDeny:
				return l.refuse(dst, ahead, v, false, "", "")
			case cmdpolicy.ActionReview:
				it := l.item(SourceTerminal, ahead, v)
				l.mu.Lock()
				it.TypedBy = slices.Clone(l.guests)
				l.mu.Unlock()
				id, approved, refusal := l.reviewed(it, v, l.notify)
				if !approved {
					return l.refuse(dst, ahead, v, false, id, refusal)
				}
				review = id
			}
			if v != nil {
				l.mu.Lock()
				if len(l.queued) == maxQueued {
					l.queued = l.queued[1:]
				}
				l.queued = append(l.queued, queuedLine{line: ahead, verdict: v, review: review})
				l.mu.Unlock()
			}
		}
		if bok && enforcing {
			// Typed without echo: nothing is displayed, the keys alone
			// are checked. A refused line is recorded without its text,
			// one that passes is not recorded here: it may be a password.
			if v, reason := l.checkUnechoed(blind, prompt); v != nil {
				return l.refuse(dst, unechoedLine, v, editor, "", reason)
			}
		}
		if ok && enforcing {
			v := l.check(line, guessed, keys)
			if v.Action() == cmdpolicy.ActionDeny {
				return l.refuse(dst, line, v, editor, "", "")
			}
			review := ""
			if v.Action() == cmdpolicy.ActionReview {
				// The invitees who typed in the line are named, so that
				// none of them approves it.
				it := l.item(SourceTerminal, line, v)
				l.mu.Lock()
				it.TypedBy = slices.Clone(l.guests)
				l.mu.Unlock()
				id, approved, refusal := l.reviewed(it, v, l.notify)
				if !approved {
					return l.refuse(dst, line, v, editor, id, refusal)
				}
				review = id
			}
			l.mu.Lock()
			l.verdict, l.review = v, review
			l.mu.Unlock()
		}
		if ok {
			// Recorded before Enter reaches the target (ADR-0097): a line
			// that cannot be recorded is not run, and the channel ends.
			l.mu.Lock()
			it := l.item(SourceTerminal, line, l.verdict)
			it.ReviewID = l.review
			if guest != "" && !slices.Contains(l.guests, guest) && len(l.guests) < maxTypedBy {
				l.guests = append(l.guests, guest) // the Enter is theirs
			}
			it.TypedBy = l.takeGuests()
			l.verdict, l.review, l.early = nil, "", line
			l.mu.Unlock()
			if err := l.report(it); err != nil {
				return fmt.Errorf("%w: %w", errCommandReport, err)
			}
		}
		if err := send(p[i : i+1]); err != nil {
			return err
		}
		seg = i + 1
	}
	if seg < len(p) {
		l.answer()
	}
	return send(p[seg:])
}

type queuedLine struct {
	line    string
	verdict *cmdpolicy.Verdict
	review  string
}

// check checks line, as displayed, and keys, the same line as typed: the
// strictest verdict holds. When the prompt of line was guessed, the line
// may begin with a prompt: what follows each space is checked too.
func (l *commandLog) check(line string, guessed bool, keys string) *cmdpolicy.Verdict {
	rank := func(v *cmdpolicy.Verdict) int {
		switch v.Action() {
		case cmdpolicy.ActionDeny:
			return 2
		case cmdpolicy.ActionReview:
			return 1
		}
		return 0
	}
	v := l.policy.Check(line, cmdpolicy.Shell)
	if keys != "" && keys != line {
		if w := l.policy.Check(keys, cmdpolicy.Shell); rank(w) > rank(v) {
			v = w
		}
	}
	if !guessed {
		return v
	}
	for i := 0; i < len(line); i++ {
		if line[i] != ' ' {
			continue
		}
		rest := strings.TrimSpace(line[i:])
		if rest == "" {
			break
		}
		if w := l.policy.Check(rest, cmdpolicy.Shell); rank(w) > rank(v) {
			v = w
		}
	}
	return v
}

// unechoedLine stands in the records for a line typed without echo that a
// policy refused: its text may be a password and is never recorded.
const unechoedLine = "(line typed without echo)"

// unechoedProbes are unrelated lines no specific pattern is expected to
// match all of: a rule that matches each of them matches anything (the
// last rule of an allow list).
var unechoedProbes = []string{"zqxjkvw", "4907152", "a", "Tr0ub4dor&3", "%:+=@~"}

// refusesAnything reports whether r alone, whatever the rules before it,
// matches every probe.
func refusesAnything(r cmdpolicy.Rule) bool {
	one, err := cmdpolicy.Compile([]cmdpolicy.Rule{r})
	if err != nil {
		return false
	}
	for _, p := range unechoedProbes {
		if one.Check(p, cmdpolicy.Shell) == nil {
			return false
		}
	}
	return true
}

// checkUnechoed checks keys, a line typed without echo, which only the
// rules that refuse act on. It returns the rule that refuses it, or nil,
// and what the user is told when a review rule does: the text is not
// shown to a reviewer, so the line is refused without a review.
//
// A rule that refuses anything (an allow list's last rule) refuses the
// line only at a line editor's prompt, where it is a command for sure:
// elsewhere it is very often a password (sudo, su, ssh, a database
// client), which such a rule must not refuse.
func (l *commandLog) checkUnechoed(keys string, prompt bool) (*cmdpolicy.Verdict, string) {
	v := l.policy.Check(keys, cmdpolicy.Shell)
	if !cmdpolicy.Refuses(v.Action()) {
		return nil, ""
	}
	if !prompt && refusesAnything(v.Rule) {
		return nil, ""
	}
	if v.Action() == cmdpolicy.ActionReview {
		return v, fmt.Sprintf("command refused by the BastionOS policy %q: a line typed without echo is not shown to a reviewer; type it with echo", v.Rule.Name)
	}
	return v, ""
}

// unseen clears a line typed ahead of one the terminal has not ended,
// which could not be checked, and tells the user. Nothing ran: nothing
// is recorded.
func (l *commandLog) unseen(dst io.Writer) error {
	if l.notify != nil {
		l.notify("\r\nBastionOS: this line was typed before the terminal answered the previous one and could not be checked; it was not run. Type it again.\r\n")
	}
	// Ctrl-U: the keys typed ahead wait in the target's input, maybe
	// behind a running command that Ctrl-C would interrupt.
	_, err := dst.Write([]byte{0x15})
	l.mu.Lock()
	l.screen.Drop()
	l.lastIn = time.Now()
	l.mu.Unlock()
	return err
}

// refuse reports a refused line, clears it on the target and tells the
// user. review and reason are those of a review that did not approve it.
func (l *commandLog) refuse(dst io.Writer, line string, v *cmdpolicy.Verdict, editor bool, review, reason string) error {
	it := l.item(SourceTerminal, line, v)
	it.ReviewID = review
	l.mu.Lock()
	it.TypedBy = l.takeGuests()
	l.mu.Unlock()
	err := l.report(it)
	if l.notify != nil {
		l.notify("\r\n" + (&deniedError{policy: v.Rule.Name, reason: reason}).Error() + "\r\n")
	}
	cancel := []byte{0x15} // Ctrl-U: the terminal's kill-line
	if editor {
		cancel = []byte{0x03} // Ctrl-C: the editor drops the line
	}
	if _, werr := dst.Write(cancel); werr != nil && err == nil {
		err = werr
	}
	l.mu.Lock()
	l.screen.Drop()
	l.lastIn = time.Now()
	l.mu.Unlock()
	if err != nil {
		return fmt.Errorf("%w: %w", errCommandReport, err)
	}
	return nil
}

// reviewed holds it, which review policy v matched, for a review and
// waits for its end, telling the user. It returns the review, whether it
// approved the command, and otherwise what the user is told.
func (l *commandLog) reviewed(it CommandItem, v *cmdpolicy.Verdict, notify func(string)) (id string, approved bool, refusal string) {
	if l.hold == nil {
		return "", false, reviewRefusal(v.Rule.Name, ReviewState{}, errReviewUnavailable)
	}
	if notify != nil {
		notify(fmt.Sprintf("\r\nBastionOS: the policy %q holds this command until a reviewer approves it; waiting...\r\n", v.Rule.Name))
	}
	st, err := l.hold(it)
	if err != nil && l.warn != nil {
		l.warn("command review failed: command refused", "error", err.Error())
	}
	if err == nil && st.Status == reviewApproved {
		if notify != nil {
			notify(fmt.Sprintf("BastionOS: approved by %s.\r\n", st.Reviewer))
		}
		return st.ID, true, ""
	}
	return st.ID, false, reviewRefusal(v.Rule.Name, st, err)
}

// Output follows what the terminal displayed and reports the lines it
// ended, before the user sees what follows them.
func (l *commandLog) Output(p []byte) error {
	l.mu.Lock()
	var lines []string
	if l.terminal {
		lines = l.screen.Output(p)
	}
	l.lastOut = time.Now()
	if !l.inSince.IsZero() {
		if d := l.lastOut.Sub(l.inSince); d <= echoMax {
			l.echoes[l.echoAt] = d
			l.echoAt = (l.echoAt + 1) % len(l.echoes)
		}
		l.inSince = time.Time{}
	}
	v, review, early := l.verdict, l.review, l.early
	var guests []string
	if len(lines) > 0 {
		l.verdict, l.review, l.early = nil, "", ""
		guests = l.takeGuests()
	}
	l.mu.Unlock()
	for i, line := range lines {
		if i > 0 {
			v, guests, review = nil, nil, ""
		}
		if i == 0 && early != "" && line == early {
			continue // reported when Enter accepted it
		}
		if v == nil {
			// A line entered while another program read the terminal,
			// which the shell runs now: what the policies said then.
			l.mu.Lock()
			for j, q := range l.queued {
				if q.line == line {
					v, review = q.verdict, q.review
					l.queued = slices.Delete(l.queued, j, j+1)
					break
				}
			}
			l.mu.Unlock()
		}
		it := l.item(SourceTerminal, line, v)
		it.TypedBy, it.ReviewID = guests, review
		if err := l.report(it); err != nil {
			return fmt.Errorf("%w: %w", errCommandReport, err)
		}
	}
	return nil
}

// typed passes what the user sends on, following it.
type typed struct {
	dst io.Writer
	log *commandLog
}

func (w typed) Write(p []byte) (int, error) {
	if err := w.log.Typed(w.dst, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// displayed follows what the terminal displays before passing it on.
type displayed struct {
	dst io.Writer
	log *commandLog
}

func (w displayed) Write(p []byte) (int, error) {
	if err := w.log.Output(p); err != nil {
		return 0, err
	}
	return w.dst.Write(p)
}

// redactCommand replaces the secrets commonly written on a command line
// (cmdpolicy.Redact).
func redactCommand(s string) (string, bool) { return cmdpolicy.Redact(s) }

// truncateUTF8 cuts s to at most n bytes without splitting a character.
func truncateUTF8(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}

// commandReporter reports one command of connection g to the control
// plane, retrying briefly: the user waits for it.
func commandReporter(cp ControlPlane, g Grant, log *slog.Logger) func(CommandItem) error {
	return func(it CommandItem) error {
		var err error
		delay := 200 * time.Millisecond
		for attempt := 1; attempt <= 3; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err = cp.Commands(ctx, g, []CommandItem{it})
			cancel()
			if err == nil {
				return nil
			}
			if attempt < 3 {
				log.Warn("command report failed, retrying", "attempt", attempt, "error", err.Error())
				time.Sleep(delay)
				delay *= 4
			}
		}
		return err
	}
}
