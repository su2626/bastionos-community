// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package guac reads and writes instructions of the Guacamole protocol,
// which guacd speaks and the console's desktop client draws (ADR-0067).
//
// An instruction is a list of elements, the first its opcode, each written
// LENGTH.VALUE where LENGTH counts the Unicode characters of VALUE,
// separated by commas and ended by a semicolon:
//
//	4.size,1.0,4.1024,3.768;
package guac

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Instruction is one instruction: its opcode and arguments.
type Instruction struct {
	Opcode string
	Args   []string
}

// New returns the instruction opcode(args...).
func New(opcode string, args ...string) Instruction {
	return Instruction{Opcode: opcode, Args: args}
}

// String encodes the instruction.
func (in Instruction) String() string {
	var b strings.Builder
	in.AppendTo(&b)
	return b.String()
}

// AppendTo writes the encoded instruction to b.
func (in Instruction) AppendTo(b *strings.Builder) {
	element(b, in.Opcode)
	for _, a := range in.Args {
		b.WriteByte(',')
		element(b, a)
	}
	b.WriteByte(';')
}

func element(b *strings.Builder, v string) {
	b.WriteString(strconv.Itoa(utf8.RuneCountInString(v)))
	b.WriteByte('.')
	b.WriteString(v)
}

// Limits bound what a Reader accepts.
type Limits struct {
	// Chars bounds the characters of one instruction, separators
	// included.
	Chars int
	// Elements bounds the elements of one instruction, the opcode
	// included.
	Elements int
}

// ErrMalformed means the stream is not Guacamole instructions, or one
// exceeds the Reader's limits.
var ErrMalformed = errors.New("guacamole: malformed instruction")

// Reader reads instructions from a stream.
type Reader struct {
	r   *bufio.Reader
	lim Limits
	raw strings.Builder
}

// NewReader reads instructions from r within lim.
func NewReader(r io.Reader, lim Limits) *Reader {
	return &Reader{r: bufio.NewReaderSize(r, 64<<10), lim: lim}
}

// Buffered reports whether bytes of another instruction are already read
// from the stream: a caller batching instructions may wait for more.
func (r *Reader) Buffered() bool { return r.r.Buffered() > 0 }

// Read returns the next instruction and its encoding as it came.
// io.EOF means the stream ended between two instructions.
func (r *Reader) Read() (Instruction, string, error) {
	r.raw.Reset()
	var in Instruction
	chars := 0
	for n := 0; ; n++ {
		if n >= r.lim.Elements {
			return Instruction{}, "", ErrMalformed
		}
		length := 0
		digits := 0
		for {
			c, err := r.r.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) && n == 0 && digits == 0 {
					return Instruction{}, "", io.EOF
				}
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				return Instruction{}, "", err
			}
			r.raw.WriteByte(c)
			chars++
			if c == '.' && digits > 0 {
				break
			}
			if c < '0' || c > '9' || digits >= 7 {
				return Instruction{}, "", ErrMalformed
			}
			length = length*10 + int(c-'0')
			digits++
		}
		if chars+length+1 > r.lim.Chars {
			return Instruction{}, "", ErrMalformed
		}
		var v strings.Builder
		for range length {
			c, size, err := r.r.ReadRune()
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = io.ErrUnexpectedEOF
				}
				return Instruction{}, "", err
			}
			if c == utf8.RuneError && size == 1 {
				return Instruction{}, "", ErrMalformed
			}
			v.WriteRune(c)
			r.raw.WriteRune(c)
		}
		chars += length
		sep, err := r.r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return Instruction{}, "", err
		}
		r.raw.WriteByte(sep)
		chars++
		if n == 0 {
			in.Opcode = v.String()
		} else {
			in.Args = append(in.Args, v.String())
		}
		switch sep {
		case ';':
			return in, r.raw.String(), nil
		case ',':
		default:
			return Instruction{}, "", ErrMalformed
		}
	}
}

// ParseAll reads every instruction of s, which must end with one.
func ParseAll(s string, lim Limits) ([]Instruction, error) {
	r := NewReader(strings.NewReader(s), lim)
	var out []Instruction
	for {
		in, _, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		out = append(out, in)
	}
}
