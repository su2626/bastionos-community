// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"strings"
	"testing"
)

// dialogRun feeds a passwd transcript, prompt by prompt (each split in two
// reads), and returns the answers sent and whether the dialog went on.
func dialogRun(prompts []string) ([]string, bool) {
	d := &passwdDialog{current: "OLD", next: "NEW"}
	var sent []string
	for _, p := range prompts {
		half := len(p) / 2
		for _, part := range []string{p[:half], p[half:]} {
			answer, ok := d.feed([]byte(part))
			if !ok {
				return sent, false
			}
			if answer != "" {
				sent = append(sent, answer)
			}
		}
	}
	return sent, true
}

func TestPasswdDialog(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prompts []string
		want    string
		ok      bool
	}{
		{"debian", []string{"Changing password for deploy.\r\nCurrent password: ", "\r\nNew password: ", "\r\nRetype new password: ",
			"\r\npasswd: password updated successfully\r\n"}, "OLD NEW NEW", true},
		{"old ubuntu", []string{"Changing password for deploy.\r\n(current) UNIX password: ", "\r\nEnter new UNIX password: ",
			"\r\nRetype new UNIX password: "}, "OLD NEW NEW", true},
		{"alpine shadow", []string{"Changing password for deploy\nOld password: ", "\nNew password: ", "\nRe-enter new password: "},
			"OLD NEW NEW", true},
		{"rhel", []string{"Changing password for user deploy.\nCurrent password: ", "\nNew password: ", "\nRetype new password: "},
			"OLD NEW NEW", true},
		{"root", []string{"New password: ", "\r\nRetype new password: ", "\r\npasswd: password updated successfully\r\n"}, "NEW NEW", true},
		{"pam asks Password", []string{"Password: ", "\nNew password: ", "\nRetype new password: "}, "OLD NEW NEW", true},
		{"quality refused", []string{"Current password: ", "New password: ", "Retype new password: ",
			"BAD PASSWORD: The password fails the dictionary check\r\nNew password: "}, "OLD NEW NEW", false},
		{"current asked twice", []string{"Current password: ", "\r\nCurrent password: "}, "OLD", false},
		{"no prompt", []string{"passwd: You may not view or modify password information for deploy.\r\n"}, "", true},
		{"line without colon", []string{"Changing password for deploy\n"}, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent, ok := dialogRun(tc.prompts)
			if got := strings.Join(sent, " "); got != tc.want || ok != tc.ok {
				t.Fatalf("answers %q, ok %v; want %q, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
	// Too much output is refused.
	d := &passwdDialog{current: "OLD", next: "NEW"}
	if _, ok := d.feed(make([]byte, maxPasswdOutput+1)); ok {
		t.Fatal("unbounded output accepted")
	}
}

func TestIsAuthFailure(t *testing.T) {
	if !isAuthFailure(errString("ssh to x: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password]")) {
		t.Fatal("authentication refusal not recognized")
	}
	if isAuthFailure(errString("dial tcp: connection refused")) || isAuthFailure(nil) {
		t.Fatal("other errors taken for a refusal")
	}
}

type errString string

func (e errString) Error() string { return string(e) }
