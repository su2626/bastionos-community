// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fromBase64url, toBase64url } from '../lib/webauthn';
import { renderApp } from '../test/render';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';

// jsdom has no WebAuthn: a stand-in PublicKeyCredential and
// navigator.credentials answer the ceremonies.
class FakeCredential {
  type = 'public-key';
  authenticatorAttachment = 'cross-platform';
  constructor(
    public id: string,
    public rawId: ArrayBuffer,
    public response: Record<string, unknown>,
  ) {}
  getClientExtensionResults() {
    return {};
  }
}

const bytes = (...b: number[]) => new Uint8Array(b).buffer;
const KEY_ID = bytes(9, 8, 7, 6);

let create: ReturnType<typeof vi.fn>;
let get: ReturnType<typeof vi.fn>;

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
  vi.stubGlobal('PublicKeyCredential', FakeCredential);
  create = vi.fn(() =>
    Promise.resolve(
      new FakeCredential(toBase64url(KEY_ID), KEY_ID, {
        clientDataJSON: bytes(1),
        attestationObject: bytes(2),
        getTransports: () => ['usb'],
      }),
    ),
  );
  get = vi.fn(() =>
    Promise.resolve(
      new FakeCredential(toBase64url(KEY_ID), KEY_ID, {
        clientDataJSON: bytes(3),
        authenticatorData: bytes(4),
        signature: bytes(5),
        userHandle: bytes(6),
      }),
    ),
  );
  Object.defineProperty(navigator, 'credentials', { configurable: true, value: { create, get } });
});

afterEach(() => {
  localStorage.clear();
  vi.unstubAllGlobals();
});

const orgs = on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } }));
const perms = on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: [] } }));
const status = (keys: number, available = true) =>
  on('GET', '/me/mfa', () => ({
    status: 200,
    body: { totp: true, confirmed_at: '2026-11-17T10:00:00Z', recovery_codes_left: 10, required: false, security_keys: keys, webauthn_available: available, security_key_required: false },
  }));

describe('security keys in the settings', () => {
  it('adds a key with a code of the app, then removes it', async () => {
    let keys: { id: string; name: string; created_at: string; last_used_at?: string }[] = [];
    const calls = fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      orgs,
      perms,
      on('GET', '/me/mfa', () => ({
        status: 200,
        body: { totp: true, confirmed_at: '2026-11-17T10:00:00Z', recovery_codes_left: 10, required: false, security_keys: keys.length, webauthn_available: true, security_key_required: false },
      })),
      on('GET', '/me/mfa/webauthn', () => ({ status: 200, body: { items: keys } })),
      on('POST', '/me/mfa/webauthn', () => ({
        status: 200,
        body: {
          options: {
            publicKey: {
              challenge: 'AQID',
              rp: { id: 'bastion.example.test', name: 'BastionOS' },
              user: { id: 'AAEC', name: 'alice', displayName: 'Alice' },
              pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
              excludeCredentials: [{ type: 'public-key', id: 'BAUG' }],
            },
          },
        },
      })),
      on('POST', '/me/mfa/webauthn/finish', (c) => {
        const k = { id: '7c9e6679-7425-40de-944b-e07fc1f90ae7', name: (c.body as { name: string }).name, created_at: '2026-11-20T03:00:00Z' };
        keys = [k];
        return { status: 201, body: k };
      }),
      on('DELETE', '/me/mfa/webauthn/7c9e6679-7425-40de-944b-e07fc1f90ae7', () => {
        keys = [];
        return { status: 204 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=security');
    expect(await screen.findByText('aucune clé')).toBeInTheDocument();
    await user.type(screen.getByLabelText('nom de la clé'), 'YubiKey 5C');
    await user.type(screen.getByLabelText(/ajouter une clé/), '123456');
    await user.click(screen.getByRole('button', { name: /ajouter ↵/ }));
    const list = await screen.findByRole('list', { name: 'clés de sécurité et passkeys' });
    expect(within(list).getByText('YubiKey 5C')).toBeInTheDocument();
    expect(within(list).getByText(/jamais utilisée/)).toBeInTheDocument();

    // The browser got binary options.
    const opts = create.mock.calls[0]?.[0] as CredentialCreationOptions;
    expect(new Uint8Array(opts.publicKey?.challenge as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
    expect(new Uint8Array(opts.publicKey?.user.id as ArrayBuffer)).toEqual(new Uint8Array([0, 1, 2]));
    expect(new Uint8Array(opts.publicKey?.excludeCredentials?.[0]?.id as ArrayBuffer)).toEqual(new Uint8Array([4, 5, 6]));
    // The server got JSON.
    const posts = calls.filter((c) => c.method === 'POST');
    expect(posts.map((c) => c.path)).toEqual(['/me/mfa/webauthn', '/me/mfa/webauthn/finish']);
    expect(posts[0]?.body).toEqual({ code: '123456' });
    expect(posts[1]?.body).toEqual({
      name: 'YubiKey 5C',
      credential: {
        id: 'CQgHBg',
        rawId: 'CQgHBg',
        type: 'public-key',
        response: { clientDataJSON: 'AQ', attestationObject: 'Ag', transports: ['usb'] },
        clientExtensionResults: {},
        authenticatorAttachment: 'cross-platform',
      },
    });

    await user.click(within(list).getByRole('button', { name: 'retirer la clé YubiKey 5C' }));
    expect(await screen.findByText('aucune clé')).toBeInTheDocument();
  });

  it('explains a request cancelled in the browser', async () => {
    create.mockRejectedValue(new DOMException('cancelled', 'NotAllowedError'));
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
      orgs,
      perms,
      status(0),
      on('GET', '/me/mfa/webauthn', () => ({ status: 200, body: { items: [] } })),
      on('POST', '/me/mfa/webauthn', () => ({ status: 200, body: { options: { publicKey: { challenge: 'AQID', user: { id: 'AA', name: 'a', displayName: 'a' } } } } })),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=security');
    await user.type(await screen.findByLabelText(/ajouter une clé/), '123456');
    await user.click(screen.getByRole('button', { name: /ajouter ↵/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Demande annulée ou expirée');
  });

  it('says why keys are not available', async () => {
    fakeServer([on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })), orgs, perms, status(0, false)]);
    renderApp('/settings?s=security');
    expect(await screen.findByText(/Indisponible ici/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/ajouter une clé/)).not.toBeInTheDocument();
  });
});

describe('security key at sign-in', () => {
  it('completes the second step with a key instead of a code', async () => {
    let state: 'verify' | 'complete' = 'verify';
    const calls = fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ mfa_state: state, csrf_token: `csrf-${state}` }) })),
      status(1),
      on('POST', '/auth/mfa/webauthn/begin', () => ({
        status: 200,
        body: { options: { publicKey: { challenge: 'BwgJ', rpId: 'bastion.example.test', allowCredentials: [{ type: 'public-key', id: 'CQgHBg' }] } } },
      })),
      on('POST', '/auth/mfa/webauthn/finish', () => {
        state = 'complete';
        return { status: 200, body: sessionInfo({ csrf_token: 'csrf-complete' }) };
      }),
      orgs,
      perms,
    ]);
    const user = userEvent.setup();
    renderApp('/');
    const step = await screen.findByRole('group', { name: 'second facteur' });
    await user.click(await within(step).findByRole('button', { name: 'utiliser une clé de sécurité' }));
    expect(await screen.findByRole('heading', { name: 'Mes accès' })).toBeInTheDocument();
    const opts = get.mock.calls[0]?.[0] as CredentialRequestOptions;
    expect(new Uint8Array(opts.publicKey?.challenge as ArrayBuffer)).toEqual(new Uint8Array([7, 8, 9]));
    expect(new Uint8Array(opts.publicKey?.allowCredentials?.[0]?.id as ArrayBuffer)).toEqual(new Uint8Array(KEY_ID));
    const finish = calls.find((c) => c.path === '/auth/mfa/webauthn/finish');
    expect(finish?.headers['X-CSRF-Token']).toBe('csrf-verify');
    expect(finish?.body).toEqual({
      credential: {
        id: 'CQgHBg',
        rawId: 'CQgHBg',
        type: 'public-key',
        response: { clientDataJSON: 'Aw', authenticatorData: 'BA', signature: 'BQ', userHandle: 'Bg' },
        clientExtensionResults: {},
        authenticatorAttachment: 'cross-platform',
      },
    });
  });

  it('offers no key without one', async () => {
    fakeServer([on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ mfa_state: 'verify' }) })), status(0)]);
    renderApp('/');
    const step = await screen.findByRole('group', { name: 'second facteur' });
    expect(within(step).getByLabelText('code')).toBeInTheDocument();
    expect(within(step).queryByRole('button', { name: 'utiliser une clé de sécurité' })).not.toBeInTheDocument();
  });
});

describe('security key required for administrators', () => {
  const required = (keys: () => number, available = true) =>
    on('GET', '/me/mfa', () => ({
      status: 200,
      body: {
        totp: true,
        confirmed_at: '2026-11-17T10:00:00Z',
        recovery_codes_left: 10,
        required: true,
        security_keys: keys(),
        webauthn_available: available,
        security_key_required: true,
      },
    }));

  it('registers a first key before going on', async () => {
    let state: 'enroll_key' | 'complete' = 'enroll_key';
    const calls = fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ mfa_state: state }) })),
      required(() => (state === 'complete' ? 1 : 0)),
      on('POST', '/me/mfa/webauthn', () => ({
        status: 200,
        body: {
          options: {
            publicKey: {
              challenge: 'AQID',
              rp: { id: 'bastion.example.test', name: 'BastionOS' },
              user: { id: 'AAEC', name: 'alice', displayName: 'Alice' },
              pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            },
          },
        },
      })),
      on('POST', '/me/mfa/webauthn/finish', (c) => {
        state = 'complete';
        return { status: 201, body: { id: '7c9e6679-7425-40de-944b-e07fc1f90ae7', name: (c.body as { name: string }).name, created_at: '2026-11-20T03:00:00Z' } };
      }),
      orgs,
      perms,
    ]);
    const user = userEvent.setup();
    renderApp('/');
    const step = await screen.findByRole('group', { name: 'clé de sécurité' });
    expect(await within(step).findByText(/Les administrateurs se connectent à la console avec une clé/)).toBeInTheDocument();
    await user.type(within(step).getByLabelText(/ajouter une clé/), '123456');
    await user.click(within(step).getByRole('button', { name: /ajouter ↵/ }));
    expect(await screen.findByRole('heading', { name: 'Mes accès' })).toBeInTheDocument();
    const finish = calls.find((c) => c.path === '/me/mfa/webauthn/finish');
    expect((finish?.body as { name: string }).name).toBe('clé de sécurité');
  });

  it('says so where no key can be registered', async () => {
    fakeServer([on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ mfa_state: 'enroll_key' }) })), required(() => 0, false)]);
    renderApp('/');
    const step = await screen.findByRole('group', { name: 'clé de sécurité' });
    expect(await within(step).findByText(/ce qui n’est pas possible ici/)).toBeInTheDocument();
    expect(within(step).queryByLabelText(/ajouter une clé/)).not.toBeInTheDocument();
    expect(within(step).getByRole('button', { name: 'annuler et se déconnecter' })).toBeInTheDocument();
  });

  it('tells an administrator with a key that the code of the app no longer signs in', async () => {
    fakeServer([on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ mfa_state: 'verify' }) })), required(() => 1)]);
    renderApp('/');
    const step = await screen.findByRole('group', { name: 'second facteur' });
    expect(await within(step).findByText(/Le code de l’application n’est plus accepté ici/)).toBeInTheDocument();
  });
});

describe('base64url', () => {
  it('round-trips', () => {
    for (const s of ['', 'AQ', 'AQI', 'AQID', '-_8', 'CQgHBg']) expect(toBase64url(fromBase64url(s))).toBe(s);
  });
});
