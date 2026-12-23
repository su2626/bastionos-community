// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
)

func limitedGrant() Grant {
	return Grant{Clipboard: &Clipboard{
		Copy:  ClipboardOp{Decided: true, Allowed: true, MaxChars: 5},
		Paste: ClipboardOp{Decided: true, Allowed: true, MaxChars: 5},
	}}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestPasteLimitHoldsThenReleases(t *testing.T) {
	g := limitedGrant()
	st := &streams{in: map[string]bool{}, blocked: map[string]bool{}}
	st.copyMax, st.pasteMax, _, _ = g.ClipLimits()
	steps := []guac.Instruction{
		guac.New("clipboard", "1", "text/plain"),
		guac.New("blob", "1", b64("héllo")),
	}
	for _, in := range steps {
		if pass, rel := st.fromBrowser(in, g); pass || rel != nil {
			t.Fatalf("%s passed before the end", in.Opcode)
		}
	}
	pass, rel := st.fromBrowser(guac.New("end", "1"), g)
	if pass || len(rel) != 3 {
		t.Fatalf("five characters: want the whole stream, got %v %d", pass, len(rel))
	}
	for _, in := range []guac.Instruction{
		guac.New("clipboard", "2", "text/plain"),
		guac.New("blob", "2", b64("hello")),
		guac.New("blob", "2", b64("!")),
	} {
		st.fromBrowser(in, g)
	}
	if pass, rel := st.fromBrowser(guac.New("end", "2"), g); pass || rel != nil {
		t.Fatal("six characters: the stream must be dropped whole")
	}
	if len(st.pastes) != 0 || len(st.in) != 0 {
		t.Fatal("streams left open")
	}
}

func TestCopyLimitDropsOverLimit(t *testing.T) {
	g := limitedGrant()
	st := &streams{in: map[string]bool{}, blocked: map[string]bool{}}
	st.copyMax, st.pasteMax, _, _ = g.ClipLimits()
	in := guac.New("clipboard", "7", "text/plain")
	if pass, _, rel := st.fromGuacd(in, g); pass || rel != nil {
		t.Fatal("held until its end")
	}
	blob := guac.New("blob", "7", b64("bonjour"))
	st.fromGuacd(blob, g)
	end := guac.New("end", "7")
	if pass, _, rel := st.fromGuacd(end, g); pass || rel != nil {
		t.Fatal("seven characters over five: dropped")
	}
	in = guac.New("clipboard", "8", "text/plain")
	st.fromGuacd(in, g)
	blob = guac.New("blob", "8", b64("ok"))
	st.fromGuacd(blob, g)
	end = guac.New("end", "8")
	if _, _, rel := st.fromGuacd(end, g); len(rel) != 3 {
		t.Fatalf("within the limit: want 3 instructions, got %d", len(rel))
	}
}

func TestNoLimitPassesAsBefore(t *testing.T) {
	g := Grant{}
	st := &streams{in: map[string]bool{}, blocked: map[string]bool{}}
	in := guac.New("clipboard", "1", "text/plain")
	if _, _, rel := st.fromGuacd(in, g); rel != nil {
		t.Fatal("no limit: nothing held")
	}
}

// The browser and guacd number their streams apart: a copy and a paste
// may both be stream 0 at once, each under its limit.
func TestCopyAndPasteOnTheSameStream(t *testing.T) {
	g := limitedGrant()
	st := &streams{in: map[string]bool{}, blocked: map[string]bool{}}
	st.copyMax, st.pasteMax, _, _ = g.ClipLimits()
	st.fromBrowser(guac.New("clipboard", "0", "text/plain"), g)
	st.fromGuacd(guac.New("clipboard", "0", "text/plain"), g)
	st.fromGuacd(guac.New("blob", "0", b64("copy")), g)
	if _, _, rel := st.fromGuacd(guac.New("end", "0"), g); len(rel) != 3 || rel[1].Args[1] != b64("copy") {
		t.Fatalf("the copy: got %v", rel)
	}
	if pass, rel := st.fromBrowser(guac.New("blob", "0", b64("too long")), g); pass || rel != nil {
		t.Fatal("the paste passed without its limit")
	}
	if pass, rel := st.fromBrowser(guac.New("end", "0"), g); pass || rel != nil {
		t.Fatal("eight characters over five: dropped")
	}
}

// A stream keeps no more than its limit, however much is sent or however
// it is cut.
func TestHeldClipboardIsBounded(t *testing.T) {
	g := limitedGrant()
	st := &streams{in: map[string]bool{}, blocked: map[string]bool{}}
	st.copyMax, st.pasteMax, _, _ = g.ClipLimits()
	st.fromBrowser(guac.New("clipboard", "1", "text/plain"), g)
	for range 1000 {
		st.fromBrowser(guac.New("blob", "1", b64("")), g)
		st.fromBrowser(guac.New("blob", "1", b64("0123456789")), g)
	}
	if h := st.pastes["1"]; h == nil || !h.over || cap(h.data) > 4*st.pasteMax*2 {
		t.Fatalf("held: %+v", h)
	}
	for i := range maxHeld {
		st.fromGuacd(guac.New("clipboard", strconv.Itoa(i), "text/plain"), g)
	}
	pass, refuse, _ := st.fromGuacd(guac.New("clipboard", "99", "text/plain"), g)
	if pass || refuse == nil || len(st.copies) != maxHeld {
		t.Fatal("one copy too many must be refused, not passed without its limit")
	}
}

// A long text comes out in blobs guacd can read, the same text.
func TestReleasedBlobsFitGuacd(t *testing.T) {
	text := strings.Repeat("é", 20_000)
	h := &heldClip{open: guac.New("clipboard", "3", "text/plain"), data: []byte(text)}
	var got []byte
	for _, in := range h.instructions() {
		if len(in.String()) > 8192 {
			t.Fatalf("%s of %d characters", in.Opcode, len(in.String()))
		}
		if in.Opcode == "blob" {
			b, err := base64.StdEncoding.DecodeString(in.Args[1])
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, b...)
		}
	}
	if string(got) != text {
		t.Fatal("the text changed")
	}
}

// A policy opens or closes the clipboard whatever the actions; it closes
// the exchange drive too, but gives no file the access does not.
func TestPolicyAndActions(t *testing.T) {
	op := func(allowed bool) *Clipboard {
		o := ClipboardOp{Decided: true, Allowed: allowed}
		return &Clipboard{Copy: o, Paste: o}
	}
	both := []string{"connect", "upload", "download"}
	for name, c := range map[string]struct {
		g           Grant
		clip, files bool
	}{
		"no policy, both actions": {Grant{Actions: both}, true, true},
		"no policy, connect only": {Grant{Actions: []string{"connect"}}, false, false},
		"refused":                 {Grant{Actions: both, Clipboard: op(false)}, false, false},
		"allowed, connect only":   {Grant{Actions: []string{"connect"}, Clipboard: op(true)}, true, false},
	} {
		told := c.g.desktopActions()
		if slices.Contains(told, "download") != c.clip || slices.Contains(told, "upload") != c.clip || !slices.Contains(told, "connect") {
			t.Errorf("%s: the browser is told %v", name, told)
		}
		if c.g.MayDownload() != c.files || c.g.MayUpload() != c.files {
			t.Errorf("%s: files %v %v", name, c.g.MayDownload(), c.g.MayUpload())
		}
	}
}
