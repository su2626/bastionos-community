// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package sshkey keeps the SSH key a program makes for itself at its first
// start: the host key of a site connector (ADR-0042) or of an access relay,
// the client key of a relay entry (ADR-0043).
package sshkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// LoadOrCreate reads the private key at path, or makes an Ed25519 key
// there when the file does not exist (created is then true). The file is
// the key's only copy. Errors never quote the file's content.
func LoadOrCreate(path string) (key ssh.Signer, created bool, err error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path from operator configuration
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, false, err
		}
		block, err := ssh.MarshalPrivateKey(priv, "")
		if err != nil {
			return nil, false, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, false, errors.New("cannot create the directory of the key")
		}
		// O_EXCL: never over a key another start wrote meanwhile.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- path from operator configuration
		if err != nil {
			return nil, false, errors.New("cannot write the key: it needs a directory the program can write to, kept across restarts")
		}
		if _, err := f.Write(pem.EncodeToMemory(block)); err != nil {
			_ = f.Close()
			return nil, false, errors.New("cannot write the key")
		}
		if err := f.Close(); err != nil {
			return nil, false, errors.New("cannot write the key")
		}
		key, err := ssh.NewSignerFromKey(priv)
		return key, true, err
	}
	if err != nil {
		return nil, false, errors.New("cannot read the key")
	}
	key, err = ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, false, errors.New("not an unencrypted private key")
	}
	return key, false, nil
}
