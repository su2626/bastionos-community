// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/width"
)

// What the terminal menu shows (ADR-0161) and how it answers keys. Nothing
// here talks to the user or to the control plane (menu.go does).

// Sequences of the user's terminal (xterm and everything that follows it).
const (
	screenEnter = "\x1b[?1049h\x1b[2J"
	screenLeave = "\x1b[?1049l\x1b[0m\x1b[?25h"
	// terminalReset undoes what a program of the target may have left on:
	// its alternate screen, attributes, a hidden cursor, a scroll region,
	// mouse reports, bracketed paste, application keys, line drawing.
	terminalReset = "\x1b[?1049l\x1b[0m\x1b[?25h\x1b[r\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?1l\x1b>\x1b(B"

	styleTitle  = "\x1b[1;33m"
	styleHead   = "\x1b[1m"
	styleDim    = "\x1b[2m"
	styleChosen = "\x1b[7m"
	styleOff    = "\x1b[0m"
	lineEnd     = "\x1b[K\r\n"
)

// What the last line says, in at most 79 columns.
const (
	menuHelp     = "Enter connect  Right details  Tab folders  Esc clear  ^R refresh  ^C quit"
	menuHelpTree = "Enter connect  Right open/details  Left close  Tab list  Esc clear  ^C quit"
	menuHelpCard = "Enter connect  Up/Down next machine  Left back  ^C quit"
)

// menuFrame is how many lines the menu takes around the list.
const menuFrame = 8

type keyName int

const (
	keyRune keyName = iota
	keyEnter
	keyUp
	keyDown
	keyLeft
	keyRight
	keyTab
	keyPageUp
	keyPageDown
	keyHome
	keyEnd
	keyBackspace
	keyClear
	keyRefresh
	keyQuit
	keyOther
)

type menuKey struct {
	name keyName
	r    rune
}

var menuSequences = map[string]keyName{
	"A": keyUp, "B": keyDown, "C": keyRight, "D": keyLeft, "H": keyHome, "F": keyEnd,
	"1~": keyHome, "7~": keyHome, "4~": keyEnd, "8~": keyEnd, "5~": keyPageUp, "6~": keyPageDown,
}

// menuKeys reads the keys of what the terminal sent.
func menuKeys(b []byte) []menuKey {
	var out []menuKey
	add := func(n keyName) { out = append(out, menuKey{name: n}) }
	for len(b) > 0 {
		if b[0] == 0x1b {
			if len(b) >= 3 && (b[1] == '[' || b[1] == 'O') {
				end := 2
				for end < len(b)-1 && (b[end] < 0x40 || b[end] > 0x7e) {
					end++
				}
				n, ok := menuSequences[string(b[2:end+1])]
				if !ok {
					n = keyOther
				}
				add(n)
				b = b[end+1:]
				continue
			}
			add(keyClear)
			b = b[1:]
			continue
		}
		r, size := utf8.DecodeRune(b)
		b = b[size:]
		switch r {
		case '\r':
			add(keyEnter)
		case 3, 4: // Ctrl-C, Ctrl-D
			add(keyQuit)
		case 8, 127:
			add(keyBackspace)
		case '\t':
			add(keyTab)
		case 14: // Ctrl-N
			add(keyDown)
		case 16: // Ctrl-P
			add(keyUp)
		case 18: // Ctrl-R
			add(keyRefresh)
		case 21: // Ctrl-U
			add(keyClear)
		default:
			if r != utf8.RuneError && unicode.IsPrint(r) {
				out = append(out, menuKey{name: keyRune, r: r})
			}
		}
	}
	return out
}

type menuAction int

const (
	menuNothing menuAction = iota
	menuOpen
	menuReload
	menuQuit
)

// menuRow is one line: an item, or a folder of the tree.
type menuRow struct {
	item  int // in items; -1 for a folder
	depth int // folders above it
	// Of a folder:
	key  string // its path
	name string
	open bool
	size int // items under it
}

// menuView is the list or the tree of folders, what is searched in it, and
// where the user is.
type menuView struct {
	user      string
	items     []TargetItem
	text      []string // what each item is searched by, lower case
	truncated bool
	loaded    bool
	orgs      bool // several organizations: they are shown
	platforms bool // some item has a platform
	remarks   bool // some item has remarks

	search []rune
	found  int       // items that match
	rows   []menuRow // what is shown of them
	at     int       // the chosen one, in rows
	top    int       // the first one on screen
	tree   bool      // folders rather than a flat list
	opened map[string]bool
	card   bool // the details of the chosen item are shown
	status string
}

const maxSearch = 64

// load shows list, staying on the chosen item when it is still there.
func (v *menuView) load(list TargetList) {
	chosen, had := v.selected()
	v.items, v.truncated, v.loaded, v.status = list.Items, list.Truncated, true, ""
	v.text = make([]string, len(v.items))
	v.orgs, v.platforms, v.remarks = false, false, false
	for i, it := range v.items {
		v.text[i] = strings.ToLower(strings.Join([]string{it.Asset, it.Address, it.Account, it.Org, it.OrgName, it.Platform, it.Folder, it.Remarks}, " "))
		v.orgs = v.orgs || it.Org != v.items[0].Org
		v.platforms = v.platforms || it.Platform != ""
		v.remarks = v.remarks || it.Remarks != ""
	}
	v.filter()
	if !had || !v.choose(chosen) {
		v.card = false
	}
}

// choose goes to an item, by what names it: the rest may have changed.
func (v *menuView) choose(it TargetItem) bool {
	i := slices.IndexFunc(v.rows, func(r menuRow) bool {
		if r.item < 0 {
			return false
		}
		o := v.items[r.item]
		return o.Org == it.Org && o.Asset == it.Asset && o.Account == it.Account && o.Protocol == it.Protocol
	})
	if i >= 0 {
		v.at = i
	}
	return i >= 0
}

// filter keeps the items that hold every word searched, and goes to the
// first one.
func (v *menuView) filter() {
	v.layout()
	v.at, v.top = 0, 0
	if len(v.search) > 0 {
		v.at = max(slices.IndexFunc(v.rows, func(r menuRow) bool { return r.item >= 0 }), 0)
	}
}

// layout makes the rows of the items that match.
func (v *menuView) layout() {
	words := strings.Fields(strings.ToLower(string(v.search)))
	var root menuFolder
	v.rows, v.found = v.rows[:0], 0
	for i, text := range v.text {
		if slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(text, w) }) {
			continue
		}
		v.found++
		if v.tree {
			root.add(v.folders(v.items[i]), i)
		} else {
			v.rows = append(v.rows, menuRow{item: i})
		}
	}
	if v.tree {
		v.unfold(&root, 0)
	}
}

// menuFolder is a folder of the tree while it is laid out.
type menuFolder struct {
	key, name string
	size      int
	folders   map[string]*menuFolder
	items     []int
}

func (f *menuFolder) add(path []string, item int) {
	f.size++
	if len(path) == 0 {
		f.items = append(f.items, item)
		return
	}
	sub := f.folders[path[0]]
	if sub == nil {
		if f.folders == nil {
			f.folders = map[string]*menuFolder{}
		}
		sub = &menuFolder{key: folderKey(f.key, path[0]), name: path[0]}
		f.folders[path[0]] = sub
	}
	sub.add(path[1:], item)
}

func folderKey(above, name string) string { return above + "\x00" + name }

// folders are the folders above an item, from the top.
func (v *menuView) folders(it TargetItem) []string {
	var out []string
	if v.orgs {
		out = append(out, orgName(it))
	}
	if it.Folder != "" {
		out = append(out, strings.Split(it.Folder, "/")...)
	}
	return out
}

// unfold adds what f holds: its folders by name, then its items. All are
// open during a search.
func (v *menuView) unfold(f *menuFolder, depth int) {
	subs := make([]*menuFolder, 0, len(f.folders))
	for _, sub := range f.folders {
		subs = append(subs, sub)
	}
	slices.SortFunc(subs, func(a, b *menuFolder) int {
		if c := strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)); c != 0 {
			return c
		}
		return strings.Compare(a.name, b.name)
	})
	for _, sub := range subs {
		open := v.opened[sub.key] || len(v.search) > 0
		v.rows = append(v.rows, menuRow{item: -1, depth: depth, key: sub.key, name: sub.name, open: open, size: sub.size})
		if open {
			v.unfold(sub, depth+1)
		}
	}
	for _, i := range f.items {
		v.rows = append(v.rows, menuRow{item: i, depth: depth})
	}
}

// toggle goes from the list to the tree or back, staying on the chosen item.
func (v *menuView) toggle() {
	chosen, had := v.selected()
	v.tree = !v.tree
	if v.tree && had {
		key := ""
		for _, name := range v.folders(chosen) {
			key = folderKey(key, name)
			v.fold(key, true)
		}
	}
	v.filter()
	if had {
		v.choose(chosen)
	}
}

func (v *menuView) fold(key string, open bool) {
	if v.opened == nil {
		v.opened = map[string]bool{}
	}
	v.opened[key] = open
}

// folder is the chosen folder, if one is.
func (v *menuView) folder() (menuRow, bool) {
	if v.at >= len(v.rows) || v.rows[v.at].item >= 0 {
		return menuRow{}, false
	}
	return v.rows[v.at], true
}

// right opens a folder, then goes into it; it shows the details of an item.
func (v *menuView) right() {
	f, ok := v.folder()
	switch {
	case !ok:
		_, v.card = v.selected()
	case f.open:
		v.at++ // a folder is never empty
	default:
		v.fold(f.key, true)
		v.layout()
	}
}

// left closes a folder, or goes to the one above.
func (v *menuView) left() {
	if f, ok := v.folder(); ok && f.open && len(v.search) == 0 {
		v.fold(f.key, false)
		v.layout()
		return
	}
	if v.at >= len(v.rows) {
		return
	}
	for i := v.at - 1; i >= 0; i-- {
		if v.rows[i].depth < v.rows[v.at].depth {
			v.at = i
			return
		}
	}
}

// cardKey applies a key while details are shown.
func (v *menuView) cardKey(k menuKey) menuAction {
	step := 0
	switch k.name {
	case keyEnter:
		return menuOpen
	case keyQuit:
		return menuQuit
	case keyRefresh:
		return menuReload
	case keyLeft, keyClear, keyBackspace:
		v.card = false
	case keyUp:
		step = -1
	case keyDown:
		step = 1
	}
	for i := v.at + step; step != 0 && i >= 0 && i < len(v.rows); i += step {
		if v.rows[i].item >= 0 {
			v.at = i
			break
		}
	}
	return menuNothing
}

func (v *menuView) selected() (TargetItem, bool) {
	if v.at >= len(v.rows) || v.rows[v.at].item < 0 {
		return TargetItem{}, false
	}
	return v.items[v.rows[v.at].item], true
}

// key applies one key; rows is the terminal's height.
func (v *menuView) key(k menuKey, rows int) menuAction {
	page := listRows(rows)
	last := max(len(v.rows)-1, 0)
	v.status = ""
	if v.card {
		return v.cardKey(k)
	}
	switch k.name {
	case keyEnter:
		if f, ok := v.folder(); ok {
			if f.open {
				v.left()
			} else {
				v.right()
			}
			return menuNothing
		}
		return menuOpen
	case keyQuit:
		return menuQuit
	case keyRefresh:
		return menuReload
	case keyTab:
		v.toggle()
	case keyRight:
		v.right()
	case keyLeft:
		v.left()
	case keyUp:
		v.at = max(v.at-1, 0)
	case keyDown:
		v.at = min(v.at+1, last)
	case keyPageUp:
		v.at = max(v.at-page, 0)
	case keyPageDown:
		v.at = min(v.at+page, last)
	case keyHome:
		v.at = 0
	case keyEnd:
		v.at = last
	case keyRune:
		if len(v.search) < maxSearch {
			v.search = append(v.search, k.r)
			v.filter()
		}
	case keyBackspace:
		if n := len(v.search); n > 0 {
			v.search = v.search[:n-1]
			v.filter()
		}
	case keyClear:
		if len(v.search) > 0 {
			v.search = v.search[:0]
			v.filter()
		}
	}
	return menuNothing
}

// terminalSize is the size to draw for: some clients say 0.
func terminalSize(cols, rows int) (int, int) {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	return max(cols, 20), rows
}

func listRows(rows int) int {
	_, rows = terminalSize(0, rows)
	return max(rows-menuFrame, 1)
}

// draw is the whole screen: drawing it again repairs whatever was on it.
func (v *menuView) draw(cols, rows int) string {
	cols, rows = terminalSize(cols, rows)
	page := listRows(rows)
	v.top = min(v.top, v.at)
	if v.at >= v.top+page {
		v.top = v.at - page + 1
	}
	var b strings.Builder
	line := func(style, text string) {
		b.WriteString(style + fit(text, cols-1) + styleOff + lineEnd)
	}
	count := fmt.Sprintf("%d / %d", v.found, len(v.items))
	if v.truncated {
		count += "+"
	}
	search := " Search: " + string(v.search)
	b.WriteString("\x1b[?25l\x1b[H")
	line(styleTitle, spread(" BastionOS", printable(v.user), cols-1))
	line("", "")
	it, chosen := v.selected()
	card := v.card && chosen
	help := menuHelp
	switch {
	case card:
		help = menuHelpCard
		v.drawCard(it, page, cols, line)
	default:
		if v.tree {
			help = menuHelpTree
		}
		line("", spread(search, count, cols-1))
		line("", "")
		v.drawRows(page, cols, line)
	}
	status := v.status
	if status == "" && v.truncated {
		status = "The list is cut: log in as <user>#<account>@<machine> for the others."
	}
	line("", " "+status)
	line("", "")
	b.WriteString(styleDim + fit(" "+help, cols-1) + styleOff + "\x1b[K\x1b[J")
	if !card {
		fmt.Fprintf(&b, "\x1b[3;%dH\x1b[?25h", min(textWidth(search)+1, cols))
	}
	return b.String()
}

// drawRows draws the head of the table and page lines of it.
func (v *menuView) drawRows(page, cols int, line func(style, text string)) {
	room := cols - 4
	head := []string{"MACHINE", "ADDRESS", "ACCOUNT"}
	if v.showsPlatforms(room) {
		head = append(head, "PLATFORM")
	}
	if v.orgs && !v.tree {
		head = append(head, "ORGANIZATION")
	}
	if v.showsRemarks(room) {
		head = append(head, "REMARKS")
	}
	widths := v.widths(head, room)
	line(styleHead, "   "+cells(head, widths))
	for i := v.top; i < v.top+page; i++ {
		text := ""
		switch {
		case i < len(v.rows):
			row := v.rows[i]
			if row.item < 0 {
				text = folderText(row)
			} else {
				text = cells(v.columns(row, room), widths)
			}
			if i == v.at {
				line(styleChosen, pad(" > "+text, cols-1))
				continue
			}
			text = "   " + text
		case i > v.top:
		case len(v.items) == 0:
			text = "   No machine is open to you. Ask your administrator."
		case len(v.rows) == 0:
			text = "   No machine matches."
		}
		line("", text)
	}
}

// drawCard draws all there is to know about it, on page lines and the three
// above them.
func (v *menuView) drawCard(it TargetItem, page, cols int, line func(style, text string)) {
	line("", "")
	line(styleHead, " "+printable(it.Asset))
	line("", "")
	login := v.user + "#" + it.Account + "@" + it.Asset
	if v.orgs {
		login += "#" + it.Org
	}
	const label = 15
	var lines []string
	for _, f := range [][2]string{
		{"Address", it.Address}, {"Account", it.Account}, {"Protocol", protocolName(it.Protocol)}, {"Platform", it.Platform},
		{"Organization", orgName(it)}, {"Folder", strings.ReplaceAll(it.Folder, "/", " / ")}, {"Direct login", login}, {"Remarks", it.Remarks},
	} {
		if f[1] == "" {
			continue
		}
		for i, part := range wrap(printable(f[1]), max(cols-label-3, 5)) {
			name := ""
			if i == 0 {
				name = f[0]
			}
			lines = append(lines, " "+pad(name, label)+part)
		}
	}
	for i := range page {
		text := ""
		if i < len(lines) {
			text = lines[i]
		}
		line("", text)
	}
}

func protocolName(p string) string {
	if p == ProtocolTelnet {
		return "Telnet"
	}
	return "SSH"
}

func orgName(it TargetItem) string {
	if it.OrgName == "" {
		return it.Org
	}
	return it.OrgName
}

// maxIndent is how many folders deep a line still moves right.
const maxIndent = 8

func indent(depth int) string { return strings.Repeat("  ", min(depth, maxIndent)) }

func folderText(r menuRow) string {
	mark := "+ "
	if r.open {
		mark = "- "
	}
	return fmt.Sprintf("%s%s%s (%d)", indent(r.depth), mark, printable(r.name), r.size)
}

// A narrow terminal keeps what a machine is chosen by.
func (v *menuView) showsPlatforms(room int) bool { return v.platforms && room >= 56 }
func (v *menuView) showsRemarks(room int) bool   { return v.remarks && room >= 70 }

// columns are the cells of an item's row, in the order of drawRows.
func (v *menuView) columns(r menuRow, room int) []string {
	it := v.items[r.item]
	account := it.Account
	if it.Protocol == ProtocolTelnet {
		account += " (telnet)"
	}
	out := []string{indent(r.depth) + printable(it.Asset), printable(it.Address), printable(account)}
	if v.showsPlatforms(room) {
		out = append(out, printable(it.Platform))
	}
	if v.orgs && !v.tree {
		out = append(out, printable(orgName(it)))
	}
	if v.showsRemarks(room) {
		out = append(out, printable(it.Remarks))
	}
	return out
}

// wrap cuts text into lines of at most n columns, between words where it
// can.
func wrap(text string, n int) []string {
	var out []string
	for textWidth(text) > n {
		w, cut, space := 0, 0, -1
		for i, r := range text {
			if w += runeWidth(r); w > n {
				cut = i
				break
			}
			if r == ' ' {
				space = i
			}
		}
		if text[cut] == ' ' {
			space = cut
		}
		if space > 0 {
			out, text = append(out, text[:space]), text[space+1:]
			continue
		}
		out, text = append(out, text[:cut]), text[cut:]
	}
	return append(out, text)
}

// widths is how wide each column is, over all the rows so that they stay put
// while the user moves, within room: the widest give way first.
func (v *menuView) widths(head []string, room int) []int {
	const gap = 2
	out := make([]int, len(head))
	for i, h := range head {
		out[i] = textWidth(h)
	}
	for _, r := range v.rows {
		if r.item < 0 {
			continue
		}
		for i, c := range v.columns(r, room) {
			out[i] = max(out[i], textWidth(c))
		}
	}
	total := gap * (len(out) - 1)
	for _, w := range out {
		total += w
	}
	for ; total > room; total-- {
		widest := 0
		for i, w := range out {
			if w > out[widest] {
				widest = i
			}
		}
		if out[widest] <= 4 {
			break
		}
		out[widest]--
	}
	return out
}

func cells(row []string, widths []int) string {
	parts := make([]string, len(row))
	for i, c := range row {
		parts[i] = pad(fit(c, widths[i]), widths[i])
	}
	return strings.Join(parts, "  ")
}

// printable is text without what could act on the terminal or reorder the
// line: control characters, and marks nobody sees.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, text)
}

func runeWidth(r rune) int {
	if unicode.In(r, unicode.Mn, unicode.Me) {
		return 0
	}
	switch width.LookupRune(r).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	}
	return 1
}

func textWidth(text string) int {
	n := 0
	for _, r := range text {
		n += runeWidth(r)
	}
	return n
}

// fit cuts text to n columns, showing that it was.
func fit(text string, n int) string {
	if textWidth(text) <= n {
		return text
	}
	w := 0
	for i, r := range text {
		if w += runeWidth(r); w > n-1 {
			return text[:i] + "…"
		}
	}
	return text
}

func pad(text string, n int) string {
	return text + strings.Repeat(" ", max(n-textWidth(text), 0))
}

// spread puts left and right at both ends of n columns, right only when it
// fits.
func spread(left, right string, n int) string {
	space := n - textWidth(left) - textWidth(right)
	if space < 1 {
		return left
	}
	return left + strings.Repeat(" ", space) + right
}
