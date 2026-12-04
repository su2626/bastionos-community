// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package pg is the PostgreSQL side of the database gateway (ADR-0032): it
// speaks the frontend/backend protocol (version 3) to clients and servers,
// authenticates the client with a connection token, the server with the
// account's credential, then relays the session and reports its
// statements.
package pg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Codes of the messages that start a connection (no type byte).
const (
	protocolVersion3 = 196608
	sslRequestCode   = 80877103
	gssEncRequest    = 80877104
	cancelRequest    = 80877102
)

// Bounds of what is read before a session is relayed.
const (
	maxStartup = 10000
	maxMessage = 1 << 20
)

var errProtocol = errors.New("postgresql protocol violation")

// readStartup reads a message without a type byte: its code, then the rest.
func readStartup(r io.Reader) (code uint32, body []byte, err error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 8 || n > maxStartup {
		return 0, nil, errProtocol
	}
	body = make([]byte, n-8)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return binary.BigEndian.Uint32(hdr[4:]), body, nil
}

// startupParams decodes the key/value pairs of a startup message.
func startupParams(body []byte) (map[string]string, error) {
	out := map[string]string{}
	for len(body) > 1 {
		k, rest, ok := bytes.Cut(body, []byte{0})
		if !ok {
			return nil, errProtocol
		}
		v, rest, ok := bytes.Cut(rest, []byte{0})
		if !ok {
			return nil, errProtocol
		}
		out[string(k)] = string(v)
		body = rest
	}
	if len(body) != 1 || body[0] != 0 {
		return nil, errProtocol
	}
	return out, nil
}

// startupMessage encodes a startup message with params in order.
func startupMessage(params [][2]string) []byte {
	var b bytes.Buffer
	b.Write([]byte{0, 0, 0, 0})
	_ = binary.Write(&b, binary.BigEndian, uint32(protocolVersion3))
	for _, p := range params {
		b.WriteString(p[0])
		b.WriteByte(0)
		b.WriteString(p[1])
		b.WriteByte(0)
	}
	b.WriteByte(0)
	out := b.Bytes()
	binary.BigEndian.PutUint32(out, uint32(len(out))) // #nosec G115 -- bounded by the parameters the gateway sends
	return out
}

// codeMessage encodes a message without a type byte made of code and body.
func codeMessage(code uint32, body []byte) []byte {
	out := make([]byte, 8, 8+len(body))
	binary.BigEndian.PutUint32(out, uint32(8+len(body))) // #nosec G115 -- small fixed bodies
	binary.BigEndian.PutUint32(out[4:], code)
	return append(out, body...)
}

// message is one typed message.
type message struct {
	typ  byte
	body []byte
}

// readMessage reads one typed message of at most limit bytes.
func readMessage(r io.Reader, limit int) (message, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return message{}, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:]))
	if n < 4 || n-4 > limit {
		return message{}, errProtocol
	}
	body := make([]byte, n-4)
	if _, err := io.ReadFull(r, body); err != nil {
		return message{}, err
	}
	return message{typ: hdr[0], body: body}, nil
}

// encode returns the message on the wire.
func (m message) encode() []byte {
	out := make([]byte, 5, 5+len(m.body))
	out[0] = m.typ
	binary.BigEndian.PutUint32(out[1:], uint32(4+len(m.body))) // #nosec G115 -- bodies are bounded by maxMessage
	return append(out, m.body...)
}

// cstring appends s and its terminating zero.
func cstring(b []byte, s string) []byte {
	return append(append(b, s...), 0)
}

// authMessage is an Authentication message of kind with data.
func authMessage(kind uint32, data []byte) message {
	body := binary.BigEndian.AppendUint32(nil, kind)
	return message{typ: 'R', body: append(body, data...)}
}

// errorMessage is a fatal ErrorResponse with an SQLSTATE and a message.
func errorMessage(code, text string) message {
	var b []byte
	b = append(b, 'S')
	b = cstring(b, "FATAL")
	b = append(b, 'V')
	b = cstring(b, "FATAL")
	b = append(b, 'C')
	b = cstring(b, code)
	b = append(b, 'M')
	b = cstring(b, text)
	b = append(b, 0)
	return message{typ: 'E', body: b}
}

// errorText returns the message of an ErrorResponse body.
func errorText(body []byte) string {
	var code, text string
	for len(body) > 1 {
		f := body[0]
		v, rest, ok := bytes.Cut(body[1:], []byte{0})
		if !ok {
			break
		}
		switch f {
		case 'C':
			code = string(v)
		case 'M':
			text = string(v)
		}
		body = rest
	}
	return fmt.Sprintf("%s (%s)", text, code)
}

// statement returns the SQL text of a client's Query or Parse message, or
// "" for any other message.
func statement(m message) string {
	switch m.typ {
	case 'Q':
		q, _, _ := bytes.Cut(m.body, []byte{0})
		return string(q)
	case 'P':
		// Parse: statement name, then the query.
		_, rest, ok := bytes.Cut(m.body, []byte{0})
		if !ok {
			return ""
		}
		q, _, _ := bytes.Cut(rest, []byte{0})
		return string(q)
	}
	return ""
}

// refusalTag quotes the refusal in the statement that replaces a refused
// one; it cannot occur in the refusal, which is an E” literal inside it.
const refusalTag = "$bastionos_refusal$"

// literal is text as an E” string literal, whatever
// standard_conforming_strings says.
func literal(text string) string {
	text = strings.ReplaceAll(text, `\`, `\\`)
	text = strings.ReplaceAll(text, "'", `\'`)
	return "E'" + strings.ReplaceAll(text, "$", `\x24`) + "'"
}

// refused is the body of the message that replaces m, a Query or Parse
// message a command policy refused: the server answers it with an error
// carrying text. A Query raises it (SQLSTATE 42501) and runs nothing; a
// Parse keeps its statement name and fails to parse (SQLSTATE 22P02, text
// as the invalid input), so that a Bind or Execute of it fails too.
func refused(m message, text string) []byte {
	if m.typ == 'Q' {
		return raise("42501", text)
	}
	name, _, _ := bytes.Cut(m.body, []byte{0})
	b := cstring(nil, string(name))
	b = cstring(b, "SELECT "+literal(text)+"::integer") // #nosec G202 -- text quoted by literal (E'' string, backslashes, quotes and $ escaped)
	return binary.BigEndian.AppendUint16(b, 0)
}

// stateUnsupported is feature_not_supported.
const stateUnsupported = "0A000"

// msgFunctionCall is what a client is told of a FunctionCall message.
const msgFunctionCall = "the BastionOS gateway does not relay function calls (fast-path); call the function in a statement"

// raise is the body of a Query that runs nothing and that the server
// answers with an error of SQLSTATE state carrying text.
func raise(state, text string) []byte {
	q := "DO " + refusalTag + "BEGIN RAISE EXCEPTION USING ERRCODE = '" + state + "', MESSAGE = " + literal(text) + "; END" + refusalTag // #nosec G202 -- state is a constant, text quoted by literal
	return cstring(nil, q)
}

// bindParams reads a Bind's statement name and parameters. The values of a
// Bind cut short (too large to hold) are left out.
func bindParams(body []byte) (string, []dbcore.Param, bool) {
	_, rest, ok := bytes.Cut(body, []byte{0}) // portal
	if !ok {
		return "", nil, false
	}
	stmt, rest, ok := bytes.Cut(rest, []byte{0})
	if !ok {
		return "", nil, false
	}
	u16 := func() (int, bool) {
		if len(rest) < 2 {
			return 0, false
		}
		v := int(binary.BigEndian.Uint16(rest))
		rest = rest[2:]
		return v, true
	}
	nf, ok := u16()
	if !ok {
		return string(stmt), nil, false
	}
	formats := make([]int, nf)
	for i := range formats {
		if formats[i], ok = u16(); !ok {
			return string(stmt), nil, false
		}
	}
	np, ok := u16()
	if !ok {
		return string(stmt), nil, false
	}
	params := make([]dbcore.Param, 0, min(np, 1024))
	for i := range np {
		if len(rest) < 4 {
			return string(stmt), nil, false
		}
		l := int32(binary.BigEndian.Uint32(rest)) // #nosec G115 -- a signed length on the wire
		rest = rest[4:]
		p := dbcore.Param{Name: "$" + strconv.Itoa(i+1)}
		switch {
		case nf == 1:
			p.Binary = formats[0] == 1
		case nf > i:
			p.Binary = formats[i] == 1
		}
		if l < 0 {
			p.Null = true
		} else {
			if int(l) > len(rest) {
				return string(stmt), nil, false
			}
			p.Value, rest = rest[:l], rest[l:]
		}
		params = append(params, p)
	}
	return string(stmt), params, true
}
