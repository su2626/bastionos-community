// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package proxy

import (
	"context"
	"errors"

	"golang.org/x/crypto/ssh"
)

// Sign-in with the user's SSH key (ADR-0161). The key replaces the
// password: the control plane says whether a key the client offers is the
// user's, the SSH library checks the client's signature, then the control
// plane opens the session, whose second factor and rules apply as after a
// password. The code is asked by keyboard-interactive once the key is
// verified (a partial success, as OpenSSH's AuthenticationMethods does).

// UserKeys is a control plane that knows its users' SSH keys.
type UserKeys interface {
	// CheckKey answers nil when key is one of username's.
	CheckKey(ctx context.Context, username string, key ssh.PublicKey, client, relay string) error
	// LoginKey opens a session for username, whose signature with key the
	// gateway verified.
	LoginKey(ctx context.Context, username string, key ssh.PublicKey, client, relay string) (Session, error)
}

func (c *HTTPControlPlane) keyRequest(username string, key ssh.PublicKey, client, relay string) map[string]any {
	body := map[string]any{"username": username, "public_key": key.Marshal(), "client_address": client}
	if relay != "" {
		body["relay_id"] = relay
	}
	return body
}

// CheckKey implements UserKeys.
func (c *HTTPControlPlane) CheckKey(ctx context.Context, username string, key ssh.PublicKey, client, relay string) error {
	return c.call(ctx, "/ssh-key/check", c.keyRequest(username, key, client, relay), nil)
}

// LoginKey implements UserKeys.
func (c *HTTPControlPlane) LoginKey(ctx context.Context, username string, key ssh.PublicKey, client, relay string) (Session, error) {
	var s Session
	err := c.call(ctx, "/ssh-key/login", c.keyRequest(username, key, client, relay), &s)
	return s, err
}

var errKeyRefused = errors.New("SSH key not accepted")

// keyOffered tells the client whether to sign with key: nothing is proved
// and nothing opens here.
func (c *conn) keyOffered(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	keys, ok := c.s.CP.(UserKeys)
	user, _, _, valid := loginTarget(meta.User())
	if _, cert := key.(*ssh.Certificate); !ok || !valid || cert || isTicket(meta.User()) {
		return nil, errKeyRefused
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.s.attemptTimeout())
	defer cancel()
	if err := keys.CheckKey(ctx, user, key, c.client, c.relay); err != nil {
		if Code(err) != "INVALID_CREDENTIALS" {
			c.s.Log.Warn("ssh key not checked", "client_address", c.client, "relay_id", c.relay, "error", err.Error())
		}
		return nil, errKeyRefused
	}
	return nil, nil
}

// keyVerified opens the user's session once the client's signature with key
// was verified, and either completes the sign-in or asks for the code.
func (c *conn) keyVerified(meta ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.s.attemptTimeout())
	defer cancel()
	sess, err := c.loginKey(ctx, meta, key, c.bannerChallenge)
	if err != nil {
		return nil, err
	}
	if sess.MFAState == "verify" {
		c.key = key
		return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: c.afterKey(sess)}}
	}
	return c.signedIn(ctx, meta.User(), sess, c.bannerChallenge)
}

// loginKey opens the control plane session of a verified key.
func (c *conn) loginKey(ctx context.Context, meta ssh.ConnMetadata, key ssh.PublicKey, challenge ssh.KeyboardInteractiveChallenge) (Session, error) {
	c.logout() // a previous attempt of this connection
	keys, ok := c.s.CP.(UserKeys)
	user, _, _, valid := loginTarget(meta.User())
	if !ok || !valid {
		return Session{}, errKeyRefused
	}
	sess, err := keys.LoginKey(ctx, user, key, c.client, c.relay)
	if err != nil {
		return Session{}, c.refuse(challenge, "key login", err)
	}
	c.session = sess.Token
	return sess, nil
}

// afterKey asks for the second factor of a user whose key was verified. A
// wrong code ended the session it was for: the next try opens another, with
// the same key, whose signature holds for this connection and this user (the
// SSH library refuses another login name after a partial success).
func (c *conn) afterKey(sess Session) func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	return func(meta ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		if c.tries++; c.tries > maxTries {
			return nil, errTooManyTries
		}
		ctx, cancel := context.WithTimeout(context.Background(), c.s.attemptTimeout())
		defer cancel()
		if c.session == "" {
			var err error
			if sess, err = c.loginKey(ctx, meta, c.key, challenge); err != nil {
				return nil, err
			}
		}
		return c.signedIn(ctx, meta.User(), sess, challenge)
	}
}

// bannerChallenge shows what a keyboard-interactive challenge would,
// outside of one: as banners. It cannot ask anything.
func (c *conn) bannerChallenge(_, instruction string, questions []string, _ []bool) ([]string, error) {
	if len(questions) > 0 {
		return nil, errors.New("nothing can be asked during a sign-in with a key")
	}
	if c.banner != nil {
		c.banner(instruction)
	}
	return nil, nil
}
