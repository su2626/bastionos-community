// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package keymap turns the scan codes a native RDP client sends into the
// keysyms of the Guacamole protocol, with guacd's own keyboard layouts:
// guacd, told the same layout (its server-layout parameter), turns each
// keysym back into the scan code the user pressed (ADR-0109).
package keymap

import (
	"bufio"
	"embed"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

//go:embed keymaps/*.keymap
var files embed.FS

// State is what changes the key a scan code gives.
type State struct {
	Shift, Caps, AltGr, Num bool
}

type cond struct{ set, clear uint8 }

const (
	modShift = 1 << iota
	modCaps
	modAltGr
	modNum
)

type def struct {
	cond   cond
	keysym uint32
}

type key struct {
	code uint8
	ext  bool
}

// Layout is one of guacd's keyboard layouts.
type Layout struct {
	// Name is guacd's name for it (server-layout).
	Name   string
	parent *Layout
	altgr  bool
	defs   map[key][]def
}

var layouts = map[string]*Layout{}

func init() {
	parsed := map[string]*rawLayout{}
	entries, err := files.ReadDir("keymaps")
	if err != nil {
		panic(err)
	}
	for _, e := range entries {
		b, err := files.ReadFile("keymaps/" + e.Name())
		if err != nil {
			panic(err)
		}
		l, err := parse(string(b))
		if err != nil {
			panic(fmt.Sprintf("keymap %s: %v", e.Name(), err))
		}
		parsed[l.name] = l
	}
	var build func(name string) *Layout
	build = func(name string) *Layout {
		if l := layouts[name]; l != nil {
			return l
		}
		r := parsed[name]
		if r == nil {
			panic("keymap: unknown layout " + name)
		}
		l := &Layout{Name: name, defs: r.defs, altgr: name == "base_altgr"}
		if r.parent != "" {
			l.parent = build(r.parent)
			l.altgr = l.altgr || l.parent.altgr
		}
		layouts[name] = l
		return l
	}
	for name := range parsed {
		build(name)
	}
}

type rawLayout struct {
	name, parent string
	defs         map[key][]def
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	return strings.Trim(s, `"`)
}

func parse(text string) (*rawLayout, error) {
	l := &rawLayout{defs: map[key][]def{}}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		word, rest, _ := strings.Cut(line, " ")
		switch word {
		case "name":
			l.name = unquote(rest)
		case "parent":
			l.parent = unquote(rest)
		case "freerdp":
		case "map":
			if err := l.mapLine(rest); err != nil {
				return nil, fmt.Errorf("%q: %w", line, err)
			}
		default:
			return nil, fmt.Errorf("unknown line %q", line)
		}
	}
	return l, sc.Err()
}

func (l *rawLayout) mapLine(rest string) error {
	lhs, rhs, ok := strings.Cut(rest, "~")
	if !ok {
		return fmt.Errorf("no ~")
	}
	var c cond
	var ext bool
	var codes []uint8
	for _, f := range strings.Fields(lhs) {
		if f[0] == '+' || f[0] == '-' {
			var m uint8
			switch f[1:] {
			case "shift":
				m = modShift
			case "caps":
				m = modCaps
			case "altgr":
				m = modAltGr
			case "num":
				m = modNum
			case "ext":
				ext = f[0] == '+'
				continue
			default:
				return fmt.Errorf("modifier %q", f)
			}
			if f[0] == '+' {
				c.set |= m
			} else {
				c.clear |= m
			}
			continue
		}
		from, to, isRange := strings.Cut(f, "..")
		a, err := strconv.ParseUint(from, 0, 8)
		if err != nil {
			return err
		}
		b := a
		if isRange {
			if b, err = strconv.ParseUint(to, 0, 8); err != nil || b < a {
				return fmt.Errorf("range %q", f)
			}
		}
		for v := a; v <= b; v++ {
			codes = append(codes, uint8(v)) //nolint:gosec // parsed with bitSize 8
		}
	}
	rhs = strings.TrimSpace(rhs)
	var syms []uint32
	if strings.HasPrefix(rhs, `"`) {
		end := strings.LastIndex(rhs, `"`)
		if end <= 0 {
			return fmt.Errorf("unterminated string")
		}
		for s := rhs[1:end]; s != ""; {
			r, n := utf8.DecodeRuneInString(s)
			s = s[n:]
			if r >= 0x100 {
				syms = append(syms, 0x01000000|uint32(r)) //nolint:gosec // a rune is never negative here
			} else {
				syms = append(syms, uint32(r)) //nolint:gosec // a rune is never negative here
			}
		}
	} else {
		tok, _, _ := strings.Cut(rhs, "#")
		v, err := strconv.ParseUint(strings.TrimSpace(tok), 0, 32)
		if err != nil {
			return err
		}
		syms = []uint32{uint32(v)}
	}
	if len(syms) != len(codes) {
		return fmt.Errorf("%d keys for %d scan codes", len(syms), len(codes))
	}
	for i, code := range codes {
		k := key{code: code, ext: ext}
		l.defs[k] = append(l.defs[k], def{cond: c, keysym: syms[i]})
	}
	return nil
}

// Of returns guacd's layout called name, nil if none.
func Of(name string) *Layout {
	if name == "base" || name == "base_altgr" {
		return nil
	}
	return layouts[name]
}

// locales maps Windows keyboard layout identifiers to guacd's layouts.
var locales = map[uint32]string{
	0x0409: "en-us-qwerty", 0x0809: "en-gb-qwerty", 0x1809: "en-gb-qwerty",
	0x040c: "fr-fr-azerty", 0x080c: "fr-be-azerty", 0x100c: "fr-ch-qwertz", 0x0c0c: "fr-ca-qwerty", 0x1009: "fr-ca-qwerty",
	0x0407: "de-de-qwertz", 0x0c07: "de-de-qwertz", 0x0807: "de-ch-qwertz", 0x1407: "de-ch-qwertz",
	0x0410: "it-it-qwerty", 0x040a: "es-es-qwerty", 0x0c0a: "es-es-qwerty", 0x080a: "es-latam-qwerty",
	0x0416: "pt-br-qwerty", 0x0816: "pt-pt-qwerty", 0x041d: "sv-se-qwerty", 0x0414: "no-no-qwerty",
	0x0406: "da-dk-qwerty", 0x040e: "hu-hu-qwertz", 0x0415: "pl-pl-qwerty", 0x0405: "cs-cz-qwertz",
	0x0418: "ro-ro-qwerty", 0x041f: "tr-tr-qwerty", 0x0411: "ja-jp-qwerty",
}

// ForLocale returns the layout for a client's keyboard layout identifier
// (its Client Core Data), US English when unknown.
func ForLocale(id uint32) *Layout {
	if name, ok := locales[id]; ok {
		return layouts[name]
	}
	if name, ok := locales[id&0xffff]; ok {
		return layouts[name]
	}
	return layouts["en-us-qwerty"]
}

// HasAltGr reports whether the layout's right Alt is AltGr.
func (l *Layout) HasAltGr() bool { return l.altgr }

// Keysym returns the keysym that scan code (extended with ext) gives in
// state st: the first definition whose conditions st meets, from the
// layout to its parents; otherwise the one that misses fewest conditions
// (guacd then presses or releases the modifiers it needs).
func (l *Layout) Keysym(code uint8, ext bool, st State) (uint32, bool) {
	var have uint8
	if st.Shift {
		have |= modShift
	}
	if st.Caps {
		have |= modCaps
	}
	if st.AltGr {
		have |= modAltGr
	}
	if st.Num {
		have |= modNum
	}
	k := key{code: code, ext: ext}
	best, bestMiss, found := uint32(0), 99, false
	for cur := l; cur != nil; cur = cur.parent {
		for _, d := range cur.defs[k] {
			miss := bits(d.cond.set&^have) + bits(d.cond.clear&have)
			if miss == 0 {
				return d.keysym, true
			}
			if miss < bestMiss {
				best, bestMiss, found = d.keysym, miss, true
			}
		}
	}
	return best, found
}

func bits(v uint8) int {
	n := 0
	for ; v != 0; v &= v - 1 {
		n++
	}
	return n
}
