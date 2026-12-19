// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mongo

import (
	"bufio"
	"context"
	"crypto/md5" // #nosec G501 -- SCRAM-SHA-1's password digest, as MongoDB defines it
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/xdg-go/scram"
	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// errServerAuth means the server refused the account's password.
var errServerAuth = errors.New("the database server refused the account's credentials")

// authSource is the database the accounts' users are defined in.
const authSource = "admin"

// open connects and signs in to the server of g with the account's
// password, by SCRAM-SHA-256 when the server offers it, SCRAM-SHA-1
// otherwise. meta is the client's driver metadata, given to the server
// in the gateway's hello. It returns the server's hello.
func (s *Server) open(ctx context.Context, g dbcore.Grant, meta bson.Raw) (net.Conn, *bufio.Reader, bson.Raw, error) {
	creds, err := s.Upstream.Credentials(ctx, s.Vault, g)
	if err != nil {
		return nil, nil, nil, err
	}
	return s.openWith(ctx, g, meta, creds)
}

// openWith is open with creds: a rotation signs in with the password it
// is given (ADR-0139).
func (s *Server) openWith(ctx context.Context, g dbcore.Grant, meta bson.Raw, creds dbcore.Credentials) (net.Conn, *bufio.Reader, bson.Raw, error) {
	addr := net.JoinHostPort(g.Address, strconv.Itoa(g.Port))
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := s.dial(dctx, "tcp", addr)
	if err != nil {
		return nil, nil, nil, err
	}
	conn := c
	if mode := s.Upstream.Mode; mode == UpstreamRequire || mode == UpstreamVerifyFull {
		cfg, _ := s.Upstream.TLSConfigWith(g.Address, creds)
		tc := tls.Client(c, cfg)
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = c.Close()
			return nil, nil, nil, err
		}
		conn = tc
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	sr := bufio.NewReader(conn)
	var hello bson.Raw
	if creds.Certificate != nil && creds.Password == "" {
		hello, err = s.signInX509(conn, sr, meta)
	} else {
		hello, err = s.signInServer(conn, sr, g.Username, creds.Password, meta)
	}
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, sr, hello, nil
}

// command sends body to the server and returns its reply, an error for
// a reply that is not ok.
func (s *Server) command(conn net.Conn, sr *bufio.Reader, body bson.D) (bson.Raw, error) {
	b, err := bson.Marshal(body)
	if err != nil {
		return nil, err
	}
	id := s.nextID()
	if _, err := conn.Write(encodeMsg(id, 0, 0, b)); err != nil {
		return nil, err
	}
	h, msgb, err := readMessage(sr, maxMessage)
	if err != nil {
		return nil, err
	}
	if h.opCode != opMsg || h.responseTo != id {
		return nil, errProtocol
	}
	m, err := parseMsg(msgb)
	if err != nil {
		return nil, err
	}
	if !isOK(m.body) {
		code, _ := m.body.Lookup("code").AsInt64OK()
		return m.body, fmt.Errorf("%w: code %d", errServerAuth, code)
	}
	return m.body, nil
}

// signInX509 signs in with the client certificate the TLS handshake
// presented (ADR-0090), by MONGODB-X509 on $external. It returns the
// server's hello.
func (s *Server) signInX509(conn net.Conn, sr *bufio.Reader, meta bson.Raw) (bson.Raw, error) {
	hello := bson.D{{Key: "hello", Value: int32(1)}}
	if meta != nil {
		hello = append(hello, bson.E{Key: "client", Value: meta})
	}
	hello = append(hello, bson.E{Key: "$db", Value: "admin"})
	reply, err := s.command(conn, sr, hello)
	if err != nil {
		return nil, fmt.Errorf("hello: %w", errors.Unwrap(err))
	}
	if v, ok := reply.Lookup("maxWireVersion").AsInt64OK(); !ok || v < 6 {
		return nil, errors.New("the server is older than MongoDB 3.6")
	}
	// The server takes the user from the certificate's subject: the
	// user CN=<account>,O=BastionOS on $external.
	if _, err := s.command(conn, sr, bson.D{{Key: "authenticate", Value: int32(1)}, {Key: "mechanism", Value: "MONGODB-X509"},
		{Key: "$db", Value: "$external"}}); err != nil {
		return nil, fmt.Errorf("%w: MONGODB-X509: %w", errServerAuth, errors.Unwrap(err))
	}
	return reply, nil
}

// signInServer says hello to the server and signs in as user. The
// server's messages may name the user, never the password; the client
// only learns that the gateway could not sign in.
func (s *Server) signInServer(conn net.Conn, sr *bufio.Reader, user, password string, meta bson.Raw) (bson.Raw, error) {
	hello := bson.D{{Key: "hello", Value: int32(1)}, {Key: "saslSupportedMechs", Value: authSource + "." + user}}
	if meta != nil {
		hello = append(hello, bson.E{Key: "client", Value: meta})
	}
	hello = append(hello, bson.E{Key: "$db", Value: "admin"})
	reply, err := s.command(conn, sr, hello)
	if err != nil {
		return nil, fmt.Errorf("hello: %w", errors.Unwrap(err))
	}
	if v, ok := reply.Lookup("maxWireVersion").AsInt64OK(); !ok || v < 6 {
		return nil, errors.New("the server is older than MongoDB 3.6")
	}
	var mechs []string
	if arr, ok := reply.Lookup("saslSupportedMechs").ArrayOK(); ok {
		vals, _ := arr.Values()
		for _, v := range vals {
			if m, ok := v.StringValueOK(); ok {
				mechs = append(mechs, m)
			}
		}
	}
	mech, hash, secret := "SCRAM-SHA-256", scram.SHA256, password // #nosec G101 -- the account's password from OpenBao, not a literal
	if len(mechs) > 0 && !slices.Contains(mechs, mech) {
		if !slices.Contains(mechs, "SCRAM-SHA-1") {
			return nil, fmt.Errorf("%w: no SCRAM mechanism offered", errServerAuth)
		}
		// MongoDB's SCRAM-SHA-1 takes this digest as the password.
		sum := md5.Sum([]byte(user + ":mongo:" + password)) // #nosec G401
		mech, hash, secret = "SCRAM-SHA-1", scram.SHA1, hex.EncodeToString(sum[:])
	}
	var client *scram.Client
	if mech == "SCRAM-SHA-1" {
		client, err = hash.NewClientUnprepped(user, secret, "")
	} else {
		client, err = hash.NewClient(user, secret, "")
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errServerAuth, err)
	}
	conv := client.NewConversation()
	step, err := conv.Step("")
	if err != nil {
		return nil, err
	}
	r, err := s.command(conn, sr, bson.D{{Key: "saslStart", Value: int32(1)}, {Key: "mechanism", Value: mech},
		{Key: "payload", Value: bson.Binary{Data: []byte(step)}}, {Key: "autoAuthorize", Value: int32(1)},
		{Key: "options", Value: bson.D{{Key: "skipEmptyExchange", Value: true}}}, {Key: "$db", Value: authSource}})
	for range 4 {
		if err != nil {
			return nil, err
		}
		done, _ := r.Lookup("done").BooleanOK()
		_, payload, _ := r.Lookup("payload").BinaryOK()
		if done && (conv.Done() || len(payload) == 0) {
			if !conv.Done() {
				// The server ended without its proof: not signed in by us.
				return nil, fmt.Errorf("%w: the server did not prove itself", errServerAuth)
			}
			return reply, nil
		}
		next, serr := conv.Step(string(payload))
		if serr != nil {
			return nil, fmt.Errorf("%w: %w", errServerAuth, serr)
		}
		if done {
			if !conv.Done() {
				return nil, fmt.Errorf("%w: the server did not prove itself", errServerAuth)
			}
			return reply, nil
		}
		conversation := r.Lookup("conversationId")
		r, err = s.command(conn, sr, bson.D{{Key: "saslContinue", Value: int32(1)},
			{Key: "conversationId", Value: conversation}, {Key: "payload", Value: bson.Binary{Data: []byte(next)}},
			{Key: "$db", Value: authSource}})
	}
	return nil, fmt.Errorf("%w: the conversation did not end", errServerAuth)
}

// isOK reports whether a reply's ok is 1, whatever its numeric type.
func isOK(reply bson.Raw) bool {
	v := reply.Lookup("ok")
	if f, ok := v.DoubleOK(); ok {
		return f == 1
	}
	n, ok := v.AsInt64OK()
	return ok && n == 1
}
