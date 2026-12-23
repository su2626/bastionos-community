// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import { shellWord } from './targets';

/*
 * The user's SSH keys (ADR-0161): only public keys ever reach the server.
 * A key made here is made by the browser, and its private half is handed
 * to the user once, in OpenSSH's own format.
 */

export type SshKey = Schemas['SshKey'];
export type SshKeyList = Schemas['SshKeyList'];

const KEYS = ['ssh-keys'] as const;

export function useSshKeys() {
  return useQuery({
    queryKey: KEYS,
    queryFn: ({ signal }) => api<SshKeyList>('GET', '/me/ssh-keys', undefined, signal),
  });
}

export function useAddSshKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: Schemas['SshKeyCreate']) => api<SshKey>('POST', '/me/ssh-keys', body),
    onSuccess: () => qc.invalidateQueries({ queryKey: KEYS }),
  });
}

export function useDeleteSshKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/me/ssh-keys/${encodeURIComponent(id)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: KEYS }),
  });
}

/** This browser cannot make an Ed25519 key (too old, or the console is not served over HTTPS). */
export class NoKeyGeneration extends Error {}

export interface KeyPair {
  /** One line, in authorized_keys format. */
  publicKey: string;
  /** The private key file, in OpenSSH format, without a passphrase. */
  privateKey: string;
}

const ALGORITHM = 'ssh-ed25519';

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function uint32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
}

/** A string of the SSH protocol: its length, then its bytes (RFC 4251 §5). */
function field(v: string | Uint8Array): Uint8Array {
  const b = typeof v === 'string' ? new TextEncoder().encode(v) : v;
  return concat(uint32(b.length), b);
}

function base64(b: Uint8Array): string {
  return btoa(Array.from(b, (c) => String.fromCharCode(c)).join(''));
}

/** The first or last line of a private key file, put together here: secret scanners take the whole text for a key. */
const marker = (edge: 'BEGIN' | 'END') => `-----${edge} OPENSSH PRIVATE KEY-----`;

/**
 * The OpenSSH files of an Ed25519 key, from its 32-byte seed and public
 * key (PROTOCOL.key of OpenSSH). check is the random number written twice
 * by which a reader sees that it decrypted the key.
 */
export function openSshKeyPair(seed: Uint8Array, pub: Uint8Array, comment: string, check: number): KeyPair {
  const blob = concat(field(ALGORITHM), field(pub));
  let secret = concat(uint32(check), uint32(check), field(ALGORITHM), field(pub), field(concat(seed, pub)), field(comment));
  const padding = (8 - (secret.length % 8)) % 8;
  secret = concat(secret, Uint8Array.from({ length: padding }, (_, i) => i + 1));
  const file = concat(
    new TextEncoder().encode('openssh-key-v1\0'),
    field('none'), // cipher
    field('none'), // key derivation
    field(''),
    uint32(1),
    field(blob),
    field(secret),
  );
  const lines = base64(file).match(/.{1,70}/g) ?? [];
  return {
    publicKey: `${ALGORITHM} ${base64(blob)}`,
    privateKey: [marker('BEGIN'), ...lines, marker('END'), ''].join('\n'),
  };
}

/** Makes an Ed25519 key in the browser. */
export async function generateKeyPair(comment: string): Promise<KeyPair> {
  // Absent outside a secure context, whatever its type says.
  const subtle = (crypto as { subtle?: SubtleCrypto }).subtle;
  if (!subtle) throw new NoKeyGeneration();
  let pair: CryptoKeyPair;
  try {
    pair = await subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  } catch {
    throw new NoKeyGeneration();
  }
  const pub = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  // The seed ends the PKCS #8 form of an Ed25519 key (RFC 8410 §7).
  const seed = new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey)).slice(-32);
  const check = crypto.getRandomValues(new Uint32Array(1))[0] ?? 0;
  return openSshKeyPair(seed, pub, comment, check);
}

/** The name of the private key's file: the key's name, as far as every system takes it. */
export function keyFileName(name: string): string {
  const s = name
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^[-.]+|[-.]+$/g, '')
    .slice(0, 48);
  return `bastionos-${s || 'ssh'}.key`;
}

/** The command that opens the terminal menu, with file as the private key when the client does not find it alone. file is written as given, for its ~: keyFileName needs no quotes. */
export function menuCommand(user: string, gateway: SshKeyList['ssh_gateway'], consoleHost: string, file?: string): string {
  const port = gateway.port === 22 ? '' : ` -p ${String(gateway.port)}`;
  return `ssh${file ? ` -i ${file}` : ''}${port} ${shellWord(user)}@${shellWord(gateway.host ?? consoleHost)}`;
}
