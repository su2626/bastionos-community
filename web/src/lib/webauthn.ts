// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/**
 * Security keys and passkeys (ADR-0056): the server sends the options of a
 * WebAuthn ceremony as JSON, binary members in base64url; the browser API
 * wants ArrayBuffers, and its answer goes back as JSON again.
 */

type JSONObject = Record<string, unknown>;

export function fromBase64url(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

export function toBase64url(b: ArrayBuffer | ArrayBufferView): string {
  const bytes = b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
  let bin = '';
  for (const c of bytes) bin += String.fromCharCode(c);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function publicKey(options: JSONObject): JSONObject {
  const pk = options.publicKey;
  if (typeof pk !== 'object' || pk === null) throw new Error('webauthn: options without publicKey');
  return pk as JSONObject;
}

function descriptors(list: unknown): PublicKeyCredentialDescriptor[] {
  if (!Array.isArray(list)) return [];
  return (list as { id: string; type: 'public-key'; transports?: AuthenticatorTransport[] }[]).map((d) => ({
    ...d,
    id: fromBase64url(d.id),
  }));
}

/** The options of navigator.credentials.create, from the server's JSON. */
export function creationOptions(options: JSONObject): CredentialCreationOptions {
  const pk = publicKey(options);
  const user = pk.user as { id: string; name: string; displayName: string };
  return {
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialCreationOptions),
      challenge: fromBase64url(pk.challenge as string),
      user: { ...user, id: fromBase64url(user.id) },
      excludeCredentials: descriptors(pk.excludeCredentials),
    },
  };
}

/** The options of navigator.credentials.get, from the server's JSON. */
export function requestOptions(options: JSONObject): CredentialRequestOptions {
  const pk = publicKey(options);
  return {
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialRequestOptions),
      challenge: fromBase64url(pk.challenge as string),
      allowCredentials: descriptors(pk.allowCredentials),
    },
  };
}

/** The browser's answer, as the JSON the server reads. */
export function credentialJSON(cred: PublicKeyCredential): JSONObject {
  const r = cred.response;
  const response: JSONObject = { clientDataJSON: toBase64url(r.clientDataJSON) };
  if ('attestationObject' in r) {
    const a = r as AuthenticatorAttestationResponse;
    response.attestationObject = toBase64url(a.attestationObject);
    if (typeof a.getTransports === 'function') response.transports = a.getTransports();
  } else {
    const a = r as AuthenticatorAssertionResponse;
    response.authenticatorData = toBase64url(a.authenticatorData);
    response.signature = toBase64url(a.signature);
    if (a.userHandle) response.userHandle = toBase64url(a.userHandle);
  }
  return {
    id: cred.id,
    rawId: toBase64url(cred.rawId),
    type: cred.type,
    response,
    clientExtensionResults: cred.getClientExtensionResults(),
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
  };
}

/** Whether this browser can use security keys at all. */
export function webauthnSupported(): boolean {
  return typeof window !== 'undefined' && typeof window.PublicKeyCredential === 'function' && !!navigator.credentials;
}

/** A refusal of the browser (cancelled, timed out, key already there). */
export function browserRefusal(e: unknown): 'cancelled' | 'exists' | null {
  if (e instanceof DOMException) {
    if (e.name === 'NotAllowedError' || e.name === 'AbortError') return 'cancelled';
    if (e.name === 'InvalidStateError') return 'exists';
  }
  return null;
}
