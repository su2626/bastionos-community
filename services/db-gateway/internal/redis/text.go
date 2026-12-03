// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package redis

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"
)

// render is the text of a command as the gateway records it and command
// policies read it: the command's name in capitals, then each argument,
// quoted as redis-cli quotes them when it holds blanks, quotes,
// backslashes or bytes that are not printable UTF-8. Arguments at the
// positions in secret are written *** instead.
func render(args [][]byte, secret map[int]bool) string {
	var b strings.Builder
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		switch {
		case secret[i]:
			b.WriteString("***")
		case i == 0:
			writeArg(&b, bytes.ToUpper(a))
		default:
			writeArg(&b, a)
		}
	}
	return b.String()
}

func writeArg(b *strings.Builder, a []byte) {
	if !needsQuotes(a) {
		b.Write(a)
		return
	}
	b.WriteByte('"')
	for len(a) > 0 {
		r, size := utf8.DecodeRune(a)
		switch {
		case r == '\\' || r == '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\a':
			b.WriteString(`\a`)
		case r == '\b':
			b.WriteString(`\b`)
		case (r == utf8.RuneError && size <= 1) || r < 0x20 || r == 0x7f:
			b.WriteString(`\x`)
			if a[0] < 0x10 {
				b.WriteByte('0')
			}
			b.WriteString(strconv.FormatUint(uint64(a[0]), 16))
			size = 1
		default:
			b.WriteRune(r)
		}
		a = a[size:]
	}
	b.WriteByte('"')
}

func needsQuotes(a []byte) bool {
	if len(a) == 0 || !utf8.Valid(a) {
		return true
	}
	for _, c := range a {
		if c <= ' ' || c == '"' || c == '\'' || c == '\\' || c == 0x7f {
			return true
		}
	}
	return false
}

// secretConfig are the parameters of CONFIG SET that hold a password.
var secretConfig = map[string]bool{
	"requirepass":              true,
	"masterauth":               true,
	"primaryauth":              true, // Valkey's name of masterauth
	"tls-key-file-pass":        true,
	"tls-client-key-file-pass": true,
}

// secrets are the positions of the arguments of a command that hold
// credentials, which its record shows as ***: AUTH's, HELLO's AUTH,
// CONFIG SET of a password, ACL SETUSER's passwords and hashes, and
// MIGRATE's AUTH and AUTH2. As for SQL (ADR-0032), this is a courtesy to
// the people who read the records, not a guarantee: the server receives
// the command unchanged, and a value written with SET is not a secret
// the gateway can tell.
func secrets(args [][]byte) map[int]bool {
	if len(args) == 0 {
		return nil
	}
	out := map[int]bool{}
	name := strings.ToUpper(string(args[0]))
	sub := ""
	if len(args) > 1 {
		sub = strings.ToUpper(string(args[1]))
	}
	switch {
	case name == "AUTH":
		for i := 1; i < len(args); i++ {
			out[i] = true
		}
	case name == "HELLO":
		for i := 2; i+2 < len(args); i++ {
			if strings.EqualFold(string(args[i]), "AUTH") {
				out[i+2] = true
				i += 2
			}
		}
	case name == "CONFIG" && sub == "SET":
		for i := 2; i+1 < len(args); i += 2 {
			if secretConfig[strings.ToLower(string(args[i]))] {
				out[i+1] = true
			}
		}
	case name == "ACL" && sub == "SETUSER":
		for i := 3; i < len(args); i++ {
			if len(args[i]) > 0 && strings.ContainsRune("<>#!", rune(args[i][0])) {
				out[i] = true
			}
		}
	case name == "MIGRATE":
		for i := 6; i < len(args); i++ {
			switch strings.ToUpper(string(args[i])) {
			case "AUTH":
				out[i+1] = true
				i++
			case "AUTH2":
				out[i+2] = true
				i += 2
			case "KEYS":
				i = len(args)
			}
		}
	}
	for i := range out {
		if i >= len(args) {
			delete(out, i)
		}
	}
	return out
}
