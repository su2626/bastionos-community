// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { api, setCsrfToken, type Schemas } from './http';
import { replaceSession, type SessionInfo } from './session';
import { creationOptions, credentialJSON, requestOptions } from './webauthn';

export type MFAStatus = Schemas['MFAStatus'];
export type TOTPEnrollment = Schemas['TOTPEnrollment'];

const STATUS = ['mfa'] as const;

/**
 * Adopts the session that replaced the current one once the second factor
 * was checked: new cookie (set by the answer) and new CSRF token.
 */
function adopt(qc: QueryClient, s: SessionInfo, fresh: boolean) {
  setCsrfToken(s.csrf_token);
  if (fresh) {
    // Signing in starts from an empty cache, as after a password.
    replaceSession(qc, s);
  } else {
    qc.setQueryData(['session'], s);
    void qc.invalidateQueries({ queryKey: STATUS });
  }
}

export function useMFAStatus() {
  return useQuery({
    queryKey: STATUS,
    queryFn: ({ signal }) => api<MFAStatus>('GET', '/me/mfa', undefined, signal),
  });
}

/** Completes a sign-in with a code of the app or a recovery code. */
export function useVerifySecondFactor() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (code: string) => api<SessionInfo>('POST', '/auth/mfa/verify', { code }),
    onSuccess: (s) => {
      adopt(qc, s, true);
    },
  });
}

/** Starts (or restarts) setting up an authenticator app. */
export function useBeginTOTP() {
  return useMutation({
    mutationFn: () => api<TOTPEnrollment>('POST', '/me/mfa/totp'),
  });
}

/**
 * Confirms the app with its first code. The answer holds the recovery codes,
 * shown once, and the session that replaces the current one: the caller
 * adopts it (useAdoptSession) in the same update as it shows the codes, so
 * that no screen renders the new session without them.
 */
export function useConfirmTOTP() {
  return useMutation({
    mutationFn: (code: string) => api<Schemas['TOTPConfirmation']>('POST', '/me/mfa/totp/confirm', { code }),
  });
}

/** Adopts a session returned by a second-factor step; fresh when signing in. */
export function useAdoptSession() {
  const qc = useQueryClient();
  return (s: SessionInfo, fresh: boolean) => {
    adopt(qc, s, fresh);
  };
}

export function useRegenerateRecoveryCodes() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (code: string) => api<Schemas['RecoveryCodes']>('POST', '/me/mfa/recovery-codes', { code }),
    onSuccess: () => qc.invalidateQueries({ queryKey: STATUS }),
  });
}

export function useDisableTOTP() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (code: string) => api<undefined>('POST', '/me/mfa/totp/disable', { code }),
    onSuccess: () => qc.invalidateQueries({ queryKey: STATUS }),
  });
}

/** The base32 secret in groups of four, easier to type. */
export function groupSecret(secret: string): string {
  return (secret.match(/.{1,4}/g) ?? []).join(' ');
}

export type SecurityKey = Schemas['SecurityKey'];

const KEYS = ['mfa', 'keys'] as const;

/** The caller's security keys and passkeys (ADR-0056). */
export function useSecurityKeys(enabled: boolean) {
  return useQuery({
    queryKey: KEYS,
    enabled,
    queryFn: ({ signal }) => api<Schemas['SecurityKeyList']>('GET', '/me/mfa/webauthn', undefined, signal),
  });
}

/**
 * Adds a security key: a current code of the app opens the request, the
 * browser asks the key, and the server keeps its answer under name.
 */
export function useAddSecurityKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ code, name }: { code: string; name: string }) => {
      const begun = await api<Schemas['WebAuthnOptions']>('POST', '/me/mfa/webauthn', { code });
      const cred = await navigator.credentials.create(creationOptions(begun.options));
      if (!(cred instanceof PublicKeyCredential)) throw new DOMException('no credential', 'NotAllowedError');
      return api<SecurityKey>('POST', '/me/mfa/webauthn/finish', { name, credential: credentialJSON(cred) });
    },
    // The session too: one that waited for a first key (ADR-0062) is
    // complete once the key is added.
    onSettled: () => Promise.all([qc.invalidateQueries({ queryKey: STATUS }), qc.invalidateQueries({ queryKey: ['session'] })]),
  });
}

export function useRemoveSecurityKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/me/mfa/webauthn/${encodeURIComponent(id)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: STATUS }),
  });
}

/** Completes a sign-in with a security key instead of a code. */
export function useSecurityKeySignIn() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      const begun = await api<Schemas['WebAuthnOptions']>('POST', '/auth/mfa/webauthn/begin');
      const cred = await navigator.credentials.get(requestOptions(begun.options));
      if (!(cred instanceof PublicKeyCredential)) throw new DOMException('no credential', 'NotAllowedError');
      return api<SessionInfo>('POST', '/auth/mfa/webauthn/finish', { credential: credentialJSON(cred) });
    },
    onSuccess: (s) => {
      adopt(qc, s, true);
    },
  });
}
