// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { AccountSecret } from './inventory';
import type { Key } from './messages';

/**
 * How an account signs in: a password, an SSH key, a bearer token
 * (ADR-0072), or a client certificate issued for each connection to a
 * database, with an optional password (ADR-0090).
 */
export type CredentialType = 'password' | 'ssh_key' | 'token' | 'certificate';

/** The credential type a select gave. */
export function credentialTypeOf(v: string): CredentialType {
  return v === 'ssh_key' || v === 'token' || v === 'certificate' ? v : 'password';
}

/** How a credential type is named to people. */
export function credentialKey(type: string): Key {
  switch (type) {
    case 'ssh_key':
      return 'accounts.sshKey';
    case 'token':
      return 'accounts.token';
    case 'certificate':
      return 'accounts.certificate';
  }
  return 'accounts.password';
}

/** What a creation form holds for a secret before it goes to the vault. */
export interface SecretInput {
  password: string;
  privateKey: string;
  passphrase: string;
  token: string;
  caCertificate: string;
}

export const noSecret: SecretInput = { password: '', privateKey: '', passphrase: '', token: '', caCertificate: '' };

/** The body to send to the vault, or null when nothing was typed: the secret can be stored later. */
export function secretBody(type: CredentialType, s: SecretInput): AccountSecret | null {
  if (type === 'ssh_key') {
    if (s.privateKey.trim() === '') return null;
    return { private_key: s.privateKey, ...(s.passphrase ? { passphrase: s.passphrase } : {}) };
  }
  if (type === 'token') {
    const token = s.token.trim();
    if (token === '') return null;
    const ca = s.caCertificate.trim();
    return { token, ...(ca ? { ca_certificate: ca + '\n' } : {}) };
  }
  return s.password === '' ? null : { password: s.password };
}
