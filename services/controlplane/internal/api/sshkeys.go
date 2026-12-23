// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package api

import (
	"context"
	"errors"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/sshkey"
)

// SSH keys of users (EP-SSH-01, ADR-0161).

func toSSHKey(k sshkey.Key) apigen.SshKey {
	out := apigen.SshKey{Id: k.ID, Name: k.Name, PublicKey: k.PublicKey, Fingerprint: k.Fingerprint, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt}
	if k.LastUsedAddress != "" {
		a := k.LastUsedAddress
		out.LastUsedAddress = &a
	}
	return out
}

func (s *Server) sshKeys() (*sshkey.Service, error) {
	if s.SSHKeys == nil {
		return nil, errors.New("SSH keys not configured")
	}
	return s.SSHKeys, nil
}

// ListMySshKeys implements GET /me/ssh-keys.
func (s *Server) ListMySshKeys(ctx context.Context, _ apigen.ListMySshKeysRequestObject) (apigen.ListMySshKeysResponseObject, error) {
	svc, err := s.sshKeys()
	if err != nil {
		return nil, err
	}
	p, _ := PrincipalFrom(ctx)
	list, err := svc.List(ctx, p.User.ID)
	if err != nil {
		return nil, err
	}
	out := apigen.ListMySshKeys200JSONResponse{Items: make([]apigen.SshKey, len(list))}
	for i, k := range list {
		out.Items[i] = toSSHKey(k)
	}
	if out.SshGateway.Port = s.SSHPublicPort; out.SshGateway.Port == 0 {
		out.SshGateway.Port = 22
	}
	if s.SSHPublicHost != "" {
		out.SshGateway.Host = &s.SSHPublicHost
	}
	return out, nil
}

// AddMySshKey implements POST /me/ssh-keys.
func (s *Server) AddMySshKey(ctx context.Context, req apigen.AddMySshKeyRequestObject) (apigen.AddMySshKeyResponseObject, error) {
	svc, err := s.sshKeys()
	if err != nil {
		return nil, err
	}
	p, _ := PrincipalFrom(ctx)
	name := ""
	if req.Body.Name != nil {
		name = *req.Body.Name
	}
	refused := func(code, title, detail string) (apigen.AddMySshKeyResponseObject, error) {
		return apigen.AddMySshKey400ApplicationProblemPlusJSONResponse{BadRequestApplicationProblemPlusJSONResponse: apigen.BadRequestApplicationProblemPlusJSONResponse(
			newProblem(400, code, title, detail))}, nil
	}
	k, err := svc.Add(ctx, p.User, name, req.Body.PublicKey, clientFrom(ctx).Address)
	switch {
	case errors.Is(err, sshkey.ErrPrivateKey):
		return refused("PRIVATE_KEY_GIVEN", "This is a private key", "Give the public key, the content of the .pub file. The private key was not kept.")
	case errors.Is(err, sshkey.ErrInvalidKey), errors.Is(err, sshkey.ErrUnsupported):
		return refused("INVALID_SSH_KEY", "Not a usable SSH public key",
			"Give one line such as ssh-ed25519 AAAA…, without options: Ed25519, ECDSA or RSA from 2048 bits.")
	case errors.Is(err, sshkey.ErrInvalidName):
		return refused("INVALID_NAME", "Give the key a name", "From 1 to 64 characters.")
	case errors.Is(err, sshkey.ErrDuplicate):
		return apigen.AddMySshKey409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"DUPLICATE_SSH_KEY", "This SSH key is already registered")}, nil
	case errors.Is(err, sshkey.ErrTooMany):
		return apigen.AddMySshKey409ApplicationProblemPlusJSONResponse{ConflictApplicationProblemPlusJSONResponse: conflict(
			"TOO_MANY_SSH_KEYS", "At most 20 SSH keys per user")}, nil
	case err != nil:
		return nil, err
	}
	return apigen.AddMySshKey201JSONResponse(toSSHKey(k)), nil
}

// DeleteMySshKey implements DELETE /me/ssh-keys/{keyId}.
func (s *Server) DeleteMySshKey(ctx context.Context, req apigen.DeleteMySshKeyRequestObject) (apigen.DeleteMySshKeyResponseObject, error) {
	svc, err := s.sshKeys()
	if err != nil {
		return nil, err
	}
	p, _ := PrincipalFrom(ctx)
	err = svc.Delete(ctx, p.User.ID, req.KeyId)
	if errors.Is(err, sshkey.ErrNotFound) {
		return apigen.DeleteMySshKey404ApplicationProblemPlusJSONResponse{NotFoundApplicationProblemPlusJSONResponse: notFound()}, nil
	} else if err != nil {
		return nil, err
	}
	return apigen.DeleteMySshKey204Response{}, nil
}
