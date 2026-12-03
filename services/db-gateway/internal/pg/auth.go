// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package pg

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- PostgreSQL's md5 password exchange, spoken only when the server asks for it
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Authentication request kinds sent by a server.
const (
	authOK          = 0
	authCleartext   = 3
	authMD5         = 5
	authSASL        = 10
	authSASLCont    = 11
	authSASLFinal   = 12
	scramMechanism  = "SCRAM-SHA-256"
	maxSCRAMRounds  = 1 << 20
	scramNonceBytes = 18
)

// errServerAuth means the server refused the account's credential or asked
// for a method the gateway does not speak.
var errServerAuth = errors.New("server authentication failed")

// authenticate answers the server's authentication requests for user with
// password until AuthenticationOk. secure is true when the link to the
// server is TLS with a verified certificate: a clear-text password is only
// sent then.
func authenticate(rw io.ReadWriter, user, password string, secure bool) error {
	var sc *scramClient
	for {
		m, err := readMessage(rw, maxMessage)
		if err != nil {
			return err
		}
		switch m.typ {
		case 'E':
			return fmt.Errorf("%w: %s", errServerAuth, errorText(m.body))
		case 'R':
		default:
			return errProtocol
		}
		if len(m.body) < 4 {
			return errProtocol
		}
		kind, data := binary.BigEndian.Uint32(m.body), m.body[4:]
		var reply []byte
		if password == "" && kind != authOK && kind != authSASLCont && kind != authSASLFinal {
			// A certificate account without a password (ADR-0090): the
			// server must accept the certificate alone.
			return fmt.Errorf("%w: the server asks for a password, and the account signs in with its certificate only (cert in pg_hba.conf)", errServerAuth)
		}
		switch kind {
		case authOK:
			return nil
		case authCleartext:
			if !secure {
				return fmt.Errorf("%w: the server asks for a clear-text password without verified TLS (BASTION_DB_SERVER_TLS=verify-full)", errServerAuth)
			}
			reply = cstring(nil, password)
		case authMD5:
			if len(data) != 4 {
				return errProtocol
			}
			reply = cstring(nil, md5Password(user, password, data))
		case authSASL:
			if !hasMechanism(data, scramMechanism) {
				return fmt.Errorf("%w: no supported SASL mechanism", errServerAuth)
			}
			sc, err = newSCRAM(password)
			if err != nil {
				return err
			}
			first := sc.clientFirst()
			reply = cstring(nil, scramMechanism)
			reply = binary.BigEndian.AppendUint32(reply, uint32(len(first))) // #nosec G115 -- a short message
			reply = append(reply, first...)
		case authSASLCont:
			if sc == nil {
				return errProtocol
			}
			final, err := sc.clientFinal(data)
			if err != nil {
				return err
			}
			reply = final
		case authSASLFinal:
			if sc == nil || !sc.verify(data) {
				return fmt.Errorf("%w: the server's SCRAM signature does not match", errServerAuth)
			}
			continue
		default:
			return fmt.Errorf("%w: authentication method %d", errServerAuth, kind)
		}
		if _, err := rw.Write(message{typ: 'p', body: reply}.encode()); err != nil {
			return err
		}
	}
}

func hasMechanism(data []byte, name string) bool {
	for _, m := range bytes.Split(data, []byte{0}) {
		if string(m) == name {
			return true
		}
	}
	return false
}

// md5Password is "md5" || md5(md5(password || user) || salt), hex.
func md5Password(user, password string, salt []byte) string {
	inner := md5.Sum([]byte(password + user)) // #nosec G401 -- the server asked for md5
	h := md5.New()                            // #nosec G401 -- the server asked for md5
	h.Write([]byte(hex.EncodeToString(inner[:])))
	h.Write(salt)
	return "md5" + hex.EncodeToString(h.Sum(nil))
}

// scramClient is the client side of SCRAM-SHA-256 (RFC 5802, RFC 7677)
// without channel binding, as PostgreSQL speaks it.
type scramClient struct {
	password  string
	nonce     string
	firstBare string
	serverSig []byte
}

func newSCRAM(password string) (*scramClient, error) {
	b := make([]byte, scramNonceBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	n := base64.RawStdEncoding.EncodeToString(b)
	// PostgreSQL takes the user from the startup message: the SCRAM user
	// name is left empty.
	return &scramClient{password: password, nonce: n, firstBare: "n=,r=" + n}, nil
}

func (c *scramClient) clientFirst() []byte { return []byte("n,," + c.firstBare) }

func (c *scramClient) clientFinal(serverFirst []byte) ([]byte, error) {
	var nonce, salt string
	iter := 0
	for f := range strings.SplitSeq(string(serverFirst), ",") {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			return nil, errProtocol
		}
		switch k {
		case "r":
			nonce = v
		case "s":
			salt = v
		case "i":
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, errProtocol
			}
			iter = n
		}
	}
	if !strings.HasPrefix(nonce, c.nonce) || len(nonce) == len(c.nonce) || iter < 1 || iter > maxSCRAMRounds {
		return nil, fmt.Errorf("%w: invalid SCRAM challenge", errServerAuth)
	}
	saltBytes, err := base64.StdEncoding.DecodeString(salt)
	if err != nil {
		return nil, errProtocol
	}
	salted, err := pbkdf2.Key(sha256.New, c.password, saltBytes, iter, sha256.Size)
	if err != nil {
		return nil, err
	}
	clientKey := hmacSHA256(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	withoutProof := "c=biws,r=" + nonce
	authMsg := c.firstBare + "," + string(serverFirst) + "," + withoutProof
	sig := hmacSHA256(storedKey[:], authMsg)
	proof := make([]byte, len(clientKey))
	for i := range clientKey {
		proof[i] = clientKey[i] ^ sig[i]
	}
	serverKey := hmacSHA256(salted, "Server Key")
	c.serverSig = hmacSHA256(serverKey, authMsg)
	return []byte(withoutProof + ",p=" + base64.StdEncoding.EncodeToString(proof)), nil
}

func (c *scramClient) verify(serverFinal []byte) bool {
	v, ok := strings.CutPrefix(string(serverFinal), "v=")
	if !ok || c.serverSig == nil {
		return false
	}
	got, err := base64.StdEncoding.DecodeString(v)
	return err == nil && hmac.Equal(got, c.serverSig)
}

func hmacSHA256(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}
