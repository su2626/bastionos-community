// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { groupSecret } from '../lib/mfa';
import { renderApp } from '../test/render';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';

const unauthorized = { status: 401, body: { type: 'about:blank', title: 'Not authenticated', status: 401, code: 'UNAUTHENTICATED' } };
const invalidCode = { status: 401, body: { type: 'about:blank', title: 'Invalid code', status: 401, code: 'INVALID_CODE' } };
const orgs = on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } }));
const noPerms = on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: [] } }));
const codes = Array.from({ length: 10 }, (_, i) => `abcd-efgh-ijkl-mn${String(i).padStart(2, '0')}`);
const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

async function signIn(user: ReturnType<typeof userEvent.setup>) {
  await user.type(await screen.findByLabelText('identifiant'), 'alice');
  await user.type(screen.getByLabelText('mot de passe'), 'correct horse');
  await user.click(screen.getByRole('button', { name: /se connecter/ }));
}

describe('second factor at sign-in', () => {
  it('says a reset is needed when the app’s secret can no longer be read', async () => {
    let state: 'none' | 'verify' = 'none';
    fakeServer([
      on('GET', '/auth/session', () => (state === 'none' ? unauthorized : { status: 200, body: sessionInfo({ mfa_state: 'verify', csrf_token: 'csrf-verify' }) })),
      on('POST', '/auth/login', () => {
        state = 'verify';
        return { status: 200, body: sessionInfo({ mfa_state: 'verify', csrf_token: 'csrf-verify' }) };
      }),
      on('POST', '/auth/mfa/verify', () => ({
        status: 409,
        body: { type: 'about:blank', title: 'The authenticator app can no longer be verified', status: 409, code: 'MFA_SEED_UNREADABLE' },
      })),
      orgs,
      noPerms,
    ]);
    const user = userEvent.setup();
    renderApp('/');
    await signIn(user);
    const step = await screen.findByRole('group', { name: 'second facteur' });
    await user.type(within(step).getByLabelText('code'), '123456');
    await user.click(within(step).getByRole('button', { name: /valider/ }));
    expect(await within(step).findByText(/ne peut plus être vérifiée.*code de secours.*réinitialiser/)).toBeInTheDocument();
  });

  it('says how long to wait after too many wrong codes', async () => {
    let state: 'none' | 'verify' = 'none';
    fakeServer([
      on('GET', '/auth/session', () => (state === 'none' ? unauthorized : { status: 200, body: sessionInfo({ mfa_state: 'verify', csrf_token: 'csrf-verify' }) })),
      on('POST', '/auth/login', () => {
        state = 'verify';
        return { status: 200, body: sessionInfo({ mfa_state: 'verify', csrf_token: 'csrf-verify' }) };
      }),
      on('POST', '/auth/mfa/verify', () => ({
        status: 429,
        body: { type: 'about:blank', title: 'Too many attempts', status: 429, code: 'RATE_LIMITED', detail: 'Retry in 4 minutes.' },
      })),
      orgs,
      noPerms,
    ]);
    const user = userEvent.setup();
    renderApp('/');
    await signIn(user);
    const step = await screen.findByRole('group', { name: 'second facteur' });
    await user.type(within(step).getByLabelText('code'), '123456');
    await user.click(within(step).getByRole('button', { name: /valider/ }));
    expect(await within(step).findByText(/Réessayez dans 4 minutes/)).toBeInTheDocument();
  });

  it('asks for a code after the password, then opens the portal on the new session', async () => {
    let state: 'none' | 'verify' | 'complete' = 'none';
    const calls = fakeServer([
      on('GET', '/auth/session', () => (state === 'none' ? unauthorized : { status: 200, body: sessionInfo({ mfa_state: state, csrf_token: `csrf-${state}` }) })),
      on('POST', '/auth/login', () => {
        state = 'verify';
        return { status: 200, body: sessionInfo({ mfa_state: 'verify', csrf_token: 'csrf-verify' }) };
      }),
      on('POST', '/auth/mfa/verify', (c) => {
        if ((c.body as { code: string }).code !== '123456') return invalidCode;
        state = 'complete';
        return { status: 200, body: sessionInfo({ csrf_token: 'csrf-complete' }) };
      }),
      orgs,
      noPerms,
    ]);
    const user = userEvent.setup();
    renderApp('/');
    await signIn(user);
    const step = await screen.findByRole('group', { name: 'second facteur' });
    expect(screen.queryByLabelText('mot de passe')).not.toBeInTheDocument();
    const field = within(step).getByLabelText('code');
    expect(field).toHaveAttribute('autocomplete', 'one-time-code');
    await user.type(field, '654321');
    await user.click(within(step).getByRole('button', { name: /valider/ }));
    expect(await within(step).findByRole('alert')).toHaveTextContent('Code incorrect ou déjà utilisé.');
    expect(field).toHaveValue('');

    await user.type(field, '123456');
    await user.click(within(step).getByRole('button', { name: /valider/ }));
    expect(await screen.findByRole('heading', { name: 'Mes accès' })).toBeInTheDocument();
    const verify = calls.filter((c) => c.path === '/auth/mfa/verify');
    expect(verify.map((c) => c.body)).toEqual([{ code: '654321' }, { code: '123456' }]);
    // The step is sent with the partial session's token.
    expect(verify[1]?.headers['X-CSRF-Token']).toBe('csrf-verify');
  });

  it('sends a partial session back to the second step, and lets the user sign out', async () => {
    let signedIn = true;
    const calls = fakeServer([
      on('GET', '/auth/session', () => (signedIn ? { status: 200, body: sessionInfo({ mfa_state: 'verify' }) } : unauthorized)),
      on('POST', '/auth/logout', () => {
        signedIn = false;
        return { status: 204 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/assets');
    const step = await screen.findByRole('group', { name: 'second facteur' });
    await user.click(within(step).getByRole('button', { name: 'annuler et se déconnecter' }));
    expect(await screen.findByLabelText('mot de passe')).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'POST' && c.path === '/auth/logout')).toBe(true);
    // Nothing beyond the session and the second-factor status (does the user
    // have a security key?) was asked for while the factor was pending (the
    // sign-in form shown after leaving lists the public SSO buttons; the
    // public branding dresses every page).
    const pendingReads = new Set(['/auth/session', '/me/mfa', '/auth/sso/providers', '/branding']);
    expect(calls.filter((c) => c.method === 'GET' && !pendingReads.has(c.path))).toHaveLength(0);
  });

  it('makes an administrator set up an app, shows the recovery codes once, then goes on', async () => {
    let state: 'none' | 'enroll' | 'complete' = 'none';
    const calls = fakeServer([
      on('GET', '/auth/session', () => (state === 'none' ? unauthorized : { status: 200, body: sessionInfo({ mfa_state: state }) })),
      on('POST', '/auth/login', () => {
        state = 'enroll';
        return { status: 200, body: sessionInfo({ mfa_state: 'enroll' }) };
      }),
      on('POST', '/me/mfa/totp', () => ({
        status: 201,
        body: { secret: SECRET, otpauth_uri: `otpauth://totp/BastionOS:alice?secret=${SECRET}`, qr_png: 'iVBORw0KGgo=' },
      })),
      on('POST', '/me/mfa/totp/confirm', () => {
        state = 'complete';
        return { status: 200, body: { recovery_codes: codes, session: sessionInfo({ csrf_token: 'csrf-after-enrol' }) } };
      }),
      orgs,
      noPerms,
    ]);
    const user = userEvent.setup();
    renderApp('/');
    await signIn(user);
    const step = await screen.findByRole('group', { name: 'application d’authentification' });
    expect(within(step).getByText(/Un second facteur est obligatoire/)).toBeInTheDocument();
    await user.click(within(step).getByRole('button', { name: /configurer une application/ }));
    const qr = await within(step).findByRole('img', { name: /QR code/ });
    expect(qr).toHaveAttribute('src', 'data:image/png;base64,iVBORw0KGgo=');
    expect(within(step).getByLabelText('clé')).toHaveTextContent(groupSecret(SECRET));
    await user.type(within(step).getByLabelText('premier code'), '123456');
    await user.click(within(step).getByRole('button', { name: /confirmer/ }));

    const shown = await screen.findByRole('region', { name: 'codes de secours' });
    expect(within(shown).getAllByRole('listitem')).toHaveLength(10);
    expect(within(shown).getByRole('link', { name: /télécharger/ })).toHaveAttribute('download', 'bastionos-recovery-codes.txt');
    // The portal waits until the user says the codes are kept.
    expect(screen.queryByRole('heading', { name: 'Mes accès' })).not.toBeInTheDocument();
    await user.click(within(shown).getByRole('button', { name: /je les ai conservés/ }));
    expect(await screen.findByRole('heading', { name: 'Mes accès' })).toBeInTheDocument();
    expect(calls.find((c) => c.path === '/me/mfa/totp/confirm')?.body).toEqual({ code: '123456' });
  });

  it('reads the session again when an answer says a second factor is now required', async () => {
    let required = false;
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ mfa_state: required ? 'enroll' : 'complete' }) })),
      on('GET', /^\/orgs\?/, () => {
        required = true;
        return { status: 403, body: { type: 'about:blank', title: 'Second factor required', status: 403, code: 'MFA_REQUIRED' } };
      }),
      noPerms,
    ]);
    renderApp('/');
    expect(await screen.findByRole('group', { name: 'application d’authentification' })).toBeInTheDocument();
  });
});

describe('security settings', () => {
  const base = [
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    orgs,
    on('GET', `/orgs/${ORG.id}/permissions`, () => ({ status: 200, body: { permissions: ['assets:read'] } })),
  ];

  it('regenerates recovery codes and removes the app with a current code', async () => {
    let totp = true;
    const calls = fakeServer([
      ...base,
      on('GET', '/me/mfa', () => ({
        status: 200,
        body: { totp, confirmed_at: totp ? '2026-11-17T10:00:00Z' : undefined, recovery_codes_left: totp ? 2 : 0, required: false },
      })),
      on('POST', '/me/mfa/recovery-codes', () => ({ status: 200, body: { recovery_codes: codes } })),
      on('POST', '/me/mfa/totp/disable', () => {
        totp = false;
        return { status: 204 };
      }),
    ]);
    const user = userEvent.setup();
    renderApp('/settings?s=security');
    expect(await screen.findByText('2 / 10 restants')).toHaveClass('bad');
    await user.type(screen.getByLabelText(/nouveaux codes de secours/), '111111');
    await user.click(screen.getByRole('button', { name: /générer/ }));
    const shown = await screen.findByRole('region', { name: 'codes de secours' });
    await user.click(within(shown).getByRole('button', { name: /je les ai conservés/ }));

    await user.type(await screen.findByLabelText(/retirer l’application/), '222222');
    await user.click(screen.getByRole('button', { name: /retirer ↵/ }));
    expect(await screen.findByRole('button', { name: /configurer une application/ })).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'POST').map((c) => [c.path, c.body])).toEqual([
      ['/me/mfa/recovery-codes', { code: '111111' }],
      ['/me/mfa/totp/disable', { code: '222222' }],
    ]);
  });

  it('offers no removal to an administrator who must keep it', async () => {
    fakeServer([
      ...base,
      on('GET', '/me/mfa', () => ({ status: 200, body: { totp: true, confirmed_at: '2026-11-17T10:00:00Z', recovery_codes_left: 10, required: true } })),
    ]);
    renderApp('/settings?s=security');
    expect(await screen.findByText(/Obligatoire pour les administrateurs/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/retirer l’application/)).not.toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'sécurité' })).toHaveAttribute('aria-current', 'page');
    });
  });
});

describe('administrator without a second factor', () => {
  it('shows a warning banner linking to the security settings', async () => {
    fakeServer([
      on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ admin_without_mfa: true }) })),
      orgs,
      noPerms,
    ]);
    renderApp('/');
    const banner = await screen.findByRole('alert');
    expect(banner).toHaveTextContent('Votre compte administrateur n’a pas de second facteur');
    expect(within(banner).getByRole('link', { name: /configurer une application/ })).toHaveAttribute('href', '/settings?s=security');
  });

  it('shows no banner otherwise', async () => {
    fakeServer([on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })), orgs, noPerms]);
    renderApp('/settings');
    expect(await screen.findByRole('heading', { level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});
