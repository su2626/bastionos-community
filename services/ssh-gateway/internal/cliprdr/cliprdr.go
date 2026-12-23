// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package cliprdr is the server side of the clipboard virtual channel
// ([MS-RDPECLIP]) for native RDP clients (ADR-0135), text only.
//
// What the user copies on their computer is offered by the client (a
// Format List); when pasting to the desktop is allowed, the server asks
// for its text at once and returns it, to be sent to guacd. Text copied on
// the desktop is offered to the client, which asks for it when the user
// pastes. Files, images and every other format are neither asked for nor
// offered.
package cliprdr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// Message types (2.2.1) and flags.
const (
	msgMonitorReady       = 0x0001
	msgFormatList         = 0x0002
	msgFormatListResponse = 0x0003
	msgFormatDataRequest  = 0x0004
	msgFormatDataResponse = 0x0005
	msgTempDirectory      = 0x0006
	msgCapabilities       = 0x0007
	msgFileContentsReq    = 0x0008
	msgFileContentsResp   = 0x0009
	msgLockClipData       = 0x000a
	msgUnlockClipData     = 0x000b

	responseOK   = 0x0001
	responseFail = 0x0002

	capsGeneral          = 0x0001
	capsVersion2         = 0x00000002
	useLongFormatNames   = 0x00000002
	formatText           = 1  // CF_TEXT
	formatUnicodeText    = 13 // CF_UNICODETEXT
	shortFormatNameBytes = 32
)

// MaxText bounds the text crossing the clipboard, in bytes of UTF-8: what
// guacd keeps of a clipboard (256 KiB).
const MaxText = 256 << 10

// ErrOverLimit refuses a text longer than the clipboard policy allows
// (ADR-0160): it is not sent at all, never cut.
var ErrOverLimit = errors.New("cliprdr: text over the clipboard limit")

// ErrProtocol is an unreadable message from the client.
var ErrProtocol = errors.New("cliprdr: protocol error")

func protoErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrProtocol, fmt.Sprintf(format, args...))
}

// Server is the clipboard of one native client.
type Server struct {
	send func([]byte) error
	// Paste allows the client's text to the desktop, Copy the desktop's to
	// the client.
	paste, copy bool
	// pasteMax and copyMax refuse a text longer than so many characters
	// (clipboard policies, ADR-0160); 0 for no limit but MaxText.
	pasteMax, copyMax int

	longNames bool   // both sides use long format names
	asked     uint32 // format asked of the client, 0 when none
	offered   []byte // the desktop's text, UTF-16LE with its NUL
	hasOffer  bool
}

// New returns the clipboard of a client; send sends a message on its
// cliprdr channel.
func New(send func([]byte) error, paste, copy bool) *Server {
	return &Server{send: send, paste: paste, copy: copy}
}

// Limit refuses a text of more than paste characters from the client, or
// of more than copy characters from the desktop; 0 is no limit but
// MaxText (ADR-0160).
func (s *Server) Limit(paste, copy int) {
	s.pasteMax, s.copyMax = max(paste, 0), max(copy, 0)
}

// over reports whether t is longer than max characters (0: no limit).
func over(t string, max int) bool {
	return max > 0 && utf8.RuneCountInString(t) > max
}

func header(typ, flags uint16, body []byte) []byte {
	b := make([]byte, 8, 8+len(body))
	binary.LittleEndian.PutUint16(b, typ)
	binary.LittleEndian.PutUint16(b[2:], flags)
	binary.LittleEndian.PutUint32(b[4:], uint32(len(body))) //nolint:gosec // bounded by MaxText
	return append(b, body...)
}

// Start opens the channel: the server's capabilities, then Monitor Ready.
func (s *Server) Start() error {
	caps := make([]byte, 4+12)
	binary.LittleEndian.PutUint16(caps, 1) // cCapabilitiesSets
	binary.LittleEndian.PutUint16(caps[4:], capsGeneral)
	binary.LittleEndian.PutUint16(caps[6:], 12)
	binary.LittleEndian.PutUint32(caps[8:], capsVersion2)
	binary.LittleEndian.PutUint32(caps[12:], useLongFormatNames)
	if err := s.send(header(msgCapabilities, 0, caps)); err != nil {
		return err
	}
	return s.send(header(msgMonitorReady, 0, nil))
}

// Handle handles one message of the client. It returns the text the
// client sent to be pasted on the desktop, if this message carried it.
func (s *Server) Handle(msg []byte) (text string, got bool, err error) {
	if len(msg) < 8 {
		return "", false, protoErr("short message")
	}
	typ := binary.LittleEndian.Uint16(msg)
	flags := binary.LittleEndian.Uint16(msg[2:])
	n := binary.LittleEndian.Uint32(msg[4:])
	body := msg[8:]
	if uint64(n) > uint64(len(body)) {
		return "", false, protoErr("message of %d bytes in %d", n, len(body))
	}
	body = body[:n]
	switch typ {
	case msgCapabilities:
		s.capabilities(body)
	case msgFormatList:
		formats := s.formats(body)
		if err := s.send(header(msgFormatListResponse, responseOK, nil)); err != nil {
			return "", false, err
		}
		if !s.paste {
			return "", false, nil
		}
		s.asked = 0
		switch {
		case formats[formatUnicodeText]:
			s.asked = formatUnicodeText
		case formats[formatText]:
			s.asked = formatText
		default:
			return "", false, nil
		}
		req := binary.LittleEndian.AppendUint32(nil, s.asked)
		return "", false, s.send(header(msgFormatDataRequest, 0, req))
	case msgFormatDataRequest:
		if len(body) < 4 {
			return "", false, protoErr("short Format Data Request")
		}
		format := binary.LittleEndian.Uint32(body)
		if !s.copy || !s.hasOffer || format != formatUnicodeText {
			return "", false, s.send(header(msgFormatDataResponse, responseFail, nil))
		}
		return "", false, s.send(header(msgFormatDataResponse, responseOK, s.offered))
	case msgFormatDataResponse:
		asked := s.asked
		s.asked = 0
		if asked == 0 || flags&responseOK == 0 {
			return "", false, nil
		}
		t := decode(body, asked)
		if over(t, s.pasteMax) {
			return "", false, ErrOverLimit
		}
		return truncate(t), true, nil
	case msgFileContentsReq:
		// No files: refused, with the stream it names.
		stream := uint32(0)
		if len(body) >= 4 {
			stream = binary.LittleEndian.Uint32(body)
		}
		return "", false, s.send(header(msgFileContentsResp, responseFail, binary.LittleEndian.AppendUint32(nil, stream)))
	case msgFormatListResponse, msgTempDirectory, msgLockClipData, msgUnlockClipData, msgMonitorReady:
	}
	return "", false, nil
}

// Offer offers the client text copied on the desktop. Nothing is sent
// when copying to the client is not allowed.
func (s *Server) Offer(text string) error {
	if !s.copy {
		return nil
	}
	if over(text, s.copyMax) {
		return ErrOverLimit
	}
	text = truncate(text)
	u := utf16.Encode([]rune(text))
	b := make([]byte, 0, 2*len(u)+2)
	for _, v := range u {
		b = binary.LittleEndian.AppendUint16(b, v)
	}
	s.offered = append(b, 0, 0)
	s.hasOffer = true
	var list []byte
	list = binary.LittleEndian.AppendUint32(list, formatUnicodeText)
	if s.longNames {
		list = append(list, 0, 0) // no name
	} else {
		list = append(list, make([]byte, shortFormatNameBytes)...)
	}
	return s.send(header(msgFormatList, 0, list))
}

func (s *Server) capabilities(b []byte) {
	if len(b) < 4 {
		return
	}
	count := int(binary.LittleEndian.Uint16(b))
	b = b[4:]
	for range count {
		if len(b) < 4 {
			return
		}
		typ, l := binary.LittleEndian.Uint16(b), int(binary.LittleEndian.Uint16(b[2:]))
		if l < 4 || l > len(b) {
			return
		}
		if typ == capsGeneral && l >= 12 {
			s.longNames = binary.LittleEndian.Uint32(b[8:])&useLongFormatNames != 0
		}
		b = b[l:]
	}
}

// formats reads the IDs of a Format List.
func (s *Server) formats(b []byte) map[uint32]bool {
	out := map[uint32]bool{}
	for len(b) >= 4 && len(out) < 1024 {
		id := binary.LittleEndian.Uint32(b)
		b = b[4:]
		out[id] = true
		if !s.longNames {
			if len(b) < shortFormatNameBytes {
				break
			}
			b = b[shortFormatNameBytes:]
			continue
		}
		// A NUL-terminated UTF-16 name.
		i := 0
		for i+1 < len(b) && (b[i] != 0 || b[i+1] != 0) {
			i += 2
		}
		if i+1 >= len(b) {
			break
		}
		b = b[i+2:]
	}
	return out
}

// decode reads text of format, up to its NUL.
func decode(b []byte, format uint32) string {
	if format == formatText {
		// CF_TEXT is in the client's code page: Latin-1 is read for it,
		// which is right for ASCII and close for Western code pages.
		r := make([]rune, 0, len(b))
		for _, c := range b {
			if c == 0 {
				break
			}
			r = append(r, rune(c))
		}
		return string(r)
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i:])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

// truncate cuts t to MaxText bytes, on a character boundary.
func truncate(t string) string {
	if len(t) <= MaxText {
		return t
	}
	n := MaxText
	for n > 0 && (t[n]&0xc0) == 0x80 {
		n--
	}
	return t[:n]
}
