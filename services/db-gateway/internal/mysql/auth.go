// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mysql

import (
	"crypto/sha1" // #nosec G505 -- mysql_native_password is defined with SHA-1
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

var (
	// errServerAuth means the server refused the account's credential.
	errServerAuth = errors.New("the database server refused the account's credential")
	// errFullAuth means the server asked for the password itself, which
	// the gateway sends only over TLS whose certificate was verified.
	errFullAuth = errors.New("the database server asks for the password itself (caching_sha2_password with an empty cache, or mysql_clear_password), which the gateway sends only over verified TLS (BASTION_DB_SERVER_TLS=verify-full)")
)

// nativeScramble answers mysql_native_password:
// SHA1(password) XOR SHA1(scramble + SHA1(SHA1(password))).
func nativeScramble(scramble []byte, password string) []byte {
	if password == "" {
		return nil
	}
	h1 := sha1.Sum([]byte(password)) // #nosec G401 -- the protocol's own hash
	h2 := sha1.Sum(h1[:])            // #nosec G401 -- the protocol's own hash
	h := sha1.New()                  // #nosec G401 -- the protocol's own hash
	h.Write(scramble)
	h.Write(h2[:])
	out := h.Sum(nil)
	for i := range out {
		out[i] ^= h1[i]
	}
	return out
}

// cachingScramble answers caching_sha2_password's fast path:
// SHA256(password) XOR SHA256(SHA256(SHA256(password)) + scramble).
func cachingScramble(scramble []byte, password string) []byte {
	if password == "" {
		return nil
	}
	h1 := sha256.Sum256([]byte(password))
	h2 := sha256.Sum256(h1[:])
	h := sha256.New()
	h.Write(h2[:])
	h.Write(scramble)
	out := h.Sum(nil)
	for i := range out {
		out[i] ^= h1[i]
	}
	return out
}

// authData is what the client sends for plugin with scramble; verified
// says whether the link to the server is TLS with a verified certificate.
func authData(plugin string, scramble []byte, password string, verified bool) ([]byte, error) {
	switch plugin {
	case pluginNative:
		return nativeScramble(scramble, password), nil
	case pluginCaching:
		return cachingScramble(scramble, password), nil
	case pluginClearText:
		if !verified {
			return nil, errFullAuth
		}
		return append([]byte(password), 0), nil
	}
	return nil, fmt.Errorf("the database server asks for the authentication plugin %q, which the gateway does not support", plugin)
}

// authenticate finishes signing in to the server after the handshake
// response with plugin: it answers plugin switches and caching_sha2's
// requests until the server's OK, which it returns with the plugin the
// account signed in with.
func authenticate(rw io.ReadWriter, plugin string, password string, verified bool) ([]byte, string, error) {
	for {
		p, err := readPacket(rw, 1<<16)
		if err != nil {
			return nil, "", err
		}
		seq := p.seq + 1
		if len(p.payload) == 0 {
			return nil, "", errProtocol
		}
		switch p.payload[0] {
		case 0x00:
			return p.payload, plugin, nil
		case 0xff:
			return nil, "", fmt.Errorf("%w: %s", errServerAuth, errText(p.payload))
		case 0xfe: // AuthSwitchRequest
			r := reader{b: p.payload[1:]}
			plugin = r.cstring()
			scramble := r.b
			if n := len(scramble); n > 0 && scramble[n-1] == 0 {
				scramble = scramble[:n-1]
			}
			data, err := authData(plugin, scramble, password, verified)
			if err != nil {
				return nil, "", err
			}
			if err := writePacket(rw, seq, data); err != nil {
				return nil, "", err
			}
		case 0x01: // AuthMoreData
			if plugin != pluginCaching || len(p.payload) < 2 {
				return nil, "", errProtocol
			}
			switch p.payload[1] {
			case 3: // fast authentication succeeded; the OK follows
			case 4: // perform full authentication: the password itself
				if !verified {
					return nil, "", errFullAuth
				}
				if err := writePacket(rw, seq, append([]byte(password), 0)); err != nil {
					return nil, "", err
				}
			default:
				return nil, "", errProtocol
			}
		default:
			return nil, "", errProtocol
		}
	}
}
