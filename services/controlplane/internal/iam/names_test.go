// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package iam

import "testing"

func TestFoldUsername(t *testing.T) {
	for in, want := range map[string]string{
		"hélène": "helene", " Hélène ": "helene", "He\u0301le\u0300ne": "helene", "Françoise": "francoise", "Björn": "bjorn",
		"Weiß": "weiss", "Œuvre": "oeuvre", "Łukasz": "lukasz", "Søren": "soren", "BOB": "bob", "иван": "иван", "": "",
	} {
		if got := FoldUsername(in); got != want {
			t.Errorf("FoldUsername(%q) = %q, want %q", in, got, want)
		}
	}
	if got := FoldAccents("Équipe réseau"); got != "Equipe reseau" {
		t.Errorf("FoldAccents = %q", got)
	}
}
