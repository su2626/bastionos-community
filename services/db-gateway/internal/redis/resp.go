// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package redis

import (
	"bufio"
	"errors"
	"io"
	"strconv"
)

// The Redis serialization protocol (RESP2 and RESP3), as far as the
// gateway reads it: whole commands from clients, and the boundaries of
// replies from servers, whose bytes it copies unchanged.

// Limits of what the gateway reads.
const (
	// maxCommand is the largest command, all arguments together, the
	// gateway holds to record and check it; a larger one ends the
	// connection.
	maxCommand = 64 << 20
	// maxAuthCommand bounds the commands of a client not yet signed in.
	maxAuthCommand = 64 << 10
	// maxArgs is the most arguments of a command.
	maxArgs = 1 << 20
	// maxInline is the longest inline command, as Redis's.
	maxInline = 64 << 10
	// maxLine is the longest line of a reply (simple strings, errors,
	// numbers, lengths).
	maxLine = 1 << 20
	// maxBulk is the largest string of a reply (Redis's
	// proto-max-bulk-len can be raised; 512 MB is its default and a sane
	// bound for a relay).
	maxBulk = 512 << 20
	// maxDepth is the deepest nesting of aggregates in a reply.
	maxDepth = 128
)

var (
	errProtocol = errors.New("protocol error")
	errTooLarge = errors.New("command too large")
)

// readLine reads a line ended by CRLF (or LF, as Redis accepts inline),
// without its end, of at most limit bytes.
func readLine(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > limit+2 {
			return nil, errTooLarge
		}
		line = append(line, chunk...)
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
	line = line[:len(line)-1]
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	return line, nil
}

// readLength reads the number of a length line, after its type byte.
func readLength(r *bufio.Reader) (int64, error) {
	line, err := readLine(r, 32)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			return 0, errProtocol
		}
		return 0, err
	}
	n, err := strconv.ParseInt(string(line), 10, 64)
	if err != nil {
		return 0, errProtocol
	}
	return n, nil
}

// readCommand reads one command of a client: an array of bulk strings,
// or an inline command (a line of words, as typed in telnet). All its
// arguments together hold at most limit bytes. An empty command (a blank
// line, an empty array) has no argument.
func readCommand(r *bufio.Reader, limit int) ([][]byte, error) {
	b, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	if b != '*' {
		_ = r.UnreadByte()
		line, err := readLine(r, min(limit, maxInline))
		if err != nil {
			return nil, err
		}
		return splitInline(line)
	}
	n, err := readLength(r)
	if err != nil {
		return nil, err
	}
	if n <= 0 {
		return nil, nil
	}
	if n > maxArgs {
		return nil, errTooLarge
	}
	args := make([][]byte, 0, min(n, 1024))
	total := 0
	for range n {
		t, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if t != '$' {
			return nil, errProtocol
		}
		size, err := readLength(r)
		if err != nil {
			return nil, err
		}
		if size < 0 {
			return nil, errProtocol
		}
		if size > int64(limit-total) {
			return nil, errTooLarge
		}
		total += int(size)
		arg := make([]byte, size+2)
		if _, err := io.ReadFull(r, arg); err != nil {
			return nil, err
		}
		if arg[size] != '\r' || arg[size+1] != '\n' {
			return nil, errProtocol
		}
		args = append(args, arg[:size])
	}
	return args, nil
}

// splitInline cuts an inline command into its arguments as Redis does
// (sdssplitargs): words separated by blanks; "..." with backslash escapes
// (\n, \r, \t, \b, \a, \xHH and any other character as itself) and '...'
// with \' only. A closing quote must be followed by a blank or the end.
func splitInline(line []byte) ([][]byte, error) {
	var args [][]byte
	i := 0
	for {
		for i < len(line) && isBlank(line[i]) {
			i++
		}
		if i == len(line) {
			return args, nil
		}
		var arg []byte
		inDouble, inSingle := false, false
		for done := false; !done; {
			switch {
			case inDouble:
				if i == len(line) {
					return nil, errProtocol // unbalanced quotes
				}
				c := line[i]
				switch {
				case c == '\\' && i+3 < len(line) && line[i+1] == 'x' && isHex(line[i+2]) && isHex(line[i+3]):
					arg = append(arg, hexValue(line[i+2])<<4|hexValue(line[i+3]))
					i += 3
				case c == '\\' && i+1 < len(line):
					i++
					switch line[i] {
					case 'n':
						arg = append(arg, '\n')
					case 'r':
						arg = append(arg, '\r')
					case 't':
						arg = append(arg, '\t')
					case 'b':
						arg = append(arg, '\b')
					case 'a':
						arg = append(arg, '\a')
					default:
						arg = append(arg, line[i])
					}
				case c == '"':
					if i+1 < len(line) && !isBlank(line[i+1]) {
						return nil, errProtocol
					}
					done = true
				default:
					arg = append(arg, c)
				}
			case inSingle:
				if i == len(line) {
					return nil, errProtocol
				}
				c := line[i]
				switch {
				case c == '\\' && i+1 < len(line) && line[i+1] == '\'':
					i++
					arg = append(arg, '\'')
				case c == '\'':
					if i+1 < len(line) && !isBlank(line[i+1]) {
						return nil, errProtocol
					}
					done = true
				default:
					arg = append(arg, c)
				}
			default:
				if i == len(line) {
					done = true
					continue
				}
				switch c := line[i]; {
				case isBlank(c):
					done = true
				case c == '"':
					inDouble = true
				case c == '\'':
					inSingle = true
				default:
					arg = append(arg, c)
				}
			}
			if i < len(line) {
				i++
			}
		}
		args = append(args, arg)
	}
}

func isBlank(c byte) bool { return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == 0 }

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexValue(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// encodeCommand is a command as an array of bulk strings.
func encodeCommand(args [][]byte) []byte {
	size := 16
	for _, a := range args {
		size += len(a) + 16
	}
	out := make([]byte, 0, size)
	out = append(out, '*')
	out = strconv.AppendInt(out, int64(len(args)), 10)
	out = append(out, '\r', '\n')
	for _, a := range args {
		out = append(out, '$')
		out = strconv.AppendInt(out, int64(len(a)), 10)
		out = append(out, '\r', '\n')
		out = append(out, a...)
		out = append(out, '\r', '\n')
	}
	return out
}

// copyReply copies one reply of a server from r to w, unchanged. It
// reports whether the reply was a RESP3 push (out-of-band data, such as
// a message of a subscribed channel), which answers no command.
func copyReply(r *bufio.Reader, w io.Writer) (push bool, err error) {
	return copyValue(r, w, 0)
}

func copyValue(r *bufio.Reader, w io.Writer, depth int) (bool, error) {
	if depth > maxDepth {
		return false, errProtocol
	}
	t, err := r.ReadByte()
	if err != nil {
		return false, err
	}
	line, err := readLine(r, maxLine)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			return false, errProtocol
		}
		return false, err
	}
	if err := writeLine(w, t, line); err != nil {
		return false, err
	}
	switch t {
	case '+', '-', ':', '_', '#', ',', '(':
		return false, nil
	case '$', '!', '=':
		n, err := strconv.ParseInt(string(line), 10, 64)
		if err != nil || n > maxBulk {
			return false, errProtocol
		}
		if n < 0 {
			return false, nil
		}
		if _, err := io.CopyN(w, r, n+2); err != nil {
			return false, err
		}
		return false, nil
	case '*', '~', '%', '>', '|':
		n, err := strconv.ParseInt(string(line), 10, 64)
		if err != nil || n > maxArgs*2 {
			return false, errProtocol
		}
		if t == '%' || t == '|' {
			n *= 2
		}
		for range max(n, 0) {
			if _, err := copyValue(r, w, depth+1); err != nil {
				return false, err
			}
		}
		if t == '|' {
			// Attributes come before the reply they describe.
			return copyValue(r, w, depth)
		}
		return t == '>', nil
	}
	return false, errProtocol
}

func writeLine(w io.Writer, t byte, line []byte) error {
	out := make([]byte, 0, len(line)+3)
	out = append(out, t)
	out = append(out, line...)
	out = append(out, '\r', '\n')
	_, err := w.Write(out)
	return err
}
