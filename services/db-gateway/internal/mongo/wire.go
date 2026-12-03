// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mongo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// Operation codes of the wire protocol the gateway speaks. OP_MSG carries
// every command since MongoDB 3.6; OP_QUERY and OP_REPLY remain for the
// first hello of older drivers.
const (
	opReply      = 1
	opQuery      = 2004
	opCompressed = 2012
	opMsg        = 2013
)

// Flags of OP_MSG.
const (
	flagChecksum   uint32 = 1 << 0
	flagMoreToCome uint32 = 1 << 1
)

// Limits. maxMessage is a server's maxMessageSizeBytes; a sign-in needs
// far less.
const (
	headerLen      = 16
	maxMessage     = 48_000_000
	maxAuthMessage = 64 << 10
	maxDocument    = 16 << 20
)

var (
	// errProtocol is a message that is not what the protocol allows.
	errProtocol = errors.New("mongodb protocol error")
	// errTooLarge is a message over the limit.
	errTooLarge = errors.New("message too large")
)

// header is a message's header.
type header struct {
	length, requestID, responseTo, opCode int32
}

// readMessage reads one whole message of at most limit bytes. It returns
// the header and the message, header included.
func readMessage(r io.Reader, limit int) (header, []byte, error) {
	var hb [headerLen]byte
	if _, err := io.ReadFull(r, hb[:]); err != nil {
		return header{}, nil, err
	}
	h := header{
		length:     int32(binary.LittleEndian.Uint32(hb[0:])),  // #nosec G115 -- the wire's int32
		requestID:  int32(binary.LittleEndian.Uint32(hb[4:])),  // #nosec G115
		responseTo: int32(binary.LittleEndian.Uint32(hb[8:])),  // #nosec G115
		opCode:     int32(binary.LittleEndian.Uint32(hb[12:])), // #nosec G115
	}
	if h.length < headerLen {
		return h, nil, errProtocol
	}
	if int(h.length) > limit {
		return h, nil, errTooLarge
	}
	b := make([]byte, h.length)
	copy(b, hb[:])
	if _, err := io.ReadFull(r, b[headerLen:]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return h, nil, err
	}
	return h, b, nil
}

// msg is an OP_MSG: its body and its document sequences.
type msg struct {
	flags uint32
	body  bson.Raw
	seqs  []sequence
}

// sequence is a section of kind 1: documents under an identifier, such
// as the documents of an insert.
type sequence struct {
	id   string
	docs []bson.Raw
}

// parseMsg reads the OP_MSG b, header included. A body and its
// sequences are checked as BSON; the checksum, when present, is not
// checked but stays in the message the gateway relays.
func parseMsg(b []byte) (msg, error) {
	var m msg
	p := b[headerLen:]
	if len(p) < 4 {
		return m, errProtocol
	}
	m.flags = binary.LittleEndian.Uint32(p)
	p = p[4:]
	if m.flags&flagChecksum != 0 {
		if len(p) < 4 {
			return m, errProtocol
		}
		p = p[:len(p)-4]
	}
	// Bits 0 to 15 are required: an unknown one is an error.
	if m.flags&0xFFFF&^(flagChecksum|flagMoreToCome) != 0 {
		return m, errProtocol
	}
	for len(p) > 0 {
		kind := p[0]
		p = p[1:]
		switch kind {
		case 0:
			if m.body != nil {
				return m, errProtocol
			}
			doc, rest, err := document(p)
			if err != nil {
				return m, err
			}
			m.body, p = doc, rest
		case 1:
			if len(p) < 4 {
				return m, errProtocol
			}
			size := int(binary.LittleEndian.Uint32(p))
			if size < 5 || size > len(p) {
				return m, errProtocol
			}
			sec := p[4:size]
			p = p[size:]
			i := bytes.IndexByte(sec, 0)
			if i < 0 {
				return m, errProtocol
			}
			s := sequence{id: string(sec[:i])}
			sec = sec[i+1:]
			for len(sec) > 0 {
				doc, rest, err := document(sec)
				if err != nil {
					return m, err
				}
				s.docs = append(s.docs, doc)
				sec = rest
			}
			m.seqs = append(m.seqs, s)
		default:
			return m, errProtocol
		}
	}
	if m.body == nil {
		return m, errProtocol
	}
	return m, nil
}

// document splits the BSON document at the start of p from what follows.
func document(p []byte) (bson.Raw, []byte, error) {
	if len(p) < 5 {
		return nil, nil, errProtocol
	}
	n := int(binary.LittleEndian.Uint32(p))
	if n < 5 || n > len(p) || n > maxDocument {
		return nil, nil, errProtocol
	}
	doc := bson.Raw(p[:n])
	if err := doc.Validate(); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errProtocol, err)
	}
	return doc, p[n:], nil
}

// query is an OP_QUERY: only its collection and its query matter here.
type query struct {
	collection string
	doc        bson.Raw
}

// parseQuery reads the OP_QUERY b, header included.
func parseQuery(b []byte) (query, error) {
	p := b[headerLen:]
	if len(p) < 4 {
		return query{}, errProtocol
	}
	p = p[4:] // flags
	i := bytes.IndexByte(p, 0)
	if i < 0 {
		return query{}, errProtocol
	}
	q := query{collection: string(p[:i])}
	p = p[i+1:]
	if len(p) < 8 {
		return query{}, errProtocol
	}
	doc, _, err := document(p[8:]) // after numberToSkip, numberToReturn
	if err != nil {
		return query{}, err
	}
	q.doc = doc
	return q, nil
}

// commandName is the first key of a command's document: its name.
func commandName(doc bson.Raw) string {
	elems, err := doc.Elements()
	if err != nil || len(elems) == 0 {
		return ""
	}
	return elems[0].Key()
}

func putHeader(b []byte, requestID, responseTo, opCode int32) {
	binary.LittleEndian.PutUint32(b[0:], uint32(len(b)))     // #nosec G115 -- bounded by the limits
	binary.LittleEndian.PutUint32(b[4:], uint32(requestID))  // #nosec G115
	binary.LittleEndian.PutUint32(b[8:], uint32(responseTo)) // #nosec G115
	binary.LittleEndian.PutUint32(b[12:], uint32(opCode))    // #nosec G115
}

// encodeMsg is an OP_MSG holding body alone.
func encodeMsg(requestID, responseTo int32, flags uint32, body []byte) []byte {
	b := make([]byte, headerLen+4+1+len(body))
	binary.LittleEndian.PutUint32(b[headerLen:], flags)
	b[headerLen+4] = 0
	copy(b[headerLen+5:], body)
	putHeader(b, requestID, responseTo, opMsg)
	return b
}

// encodeReply is an OP_REPLY holding doc, the answer to an OP_QUERY.
func encodeReply(requestID, responseTo int32, doc []byte) []byte {
	b := make([]byte, headerLen+20+len(doc))
	// responseFlags 0 (AwaitCapable is irrelevant here), cursorID 0,
	// startingFrom 0, numberReturned 1.
	binary.LittleEndian.PutUint32(b[headerLen+16:], 1)
	copy(b[headerLen+20:], doc)
	putHeader(b, requestID, responseTo, opReply)
	return b
}
