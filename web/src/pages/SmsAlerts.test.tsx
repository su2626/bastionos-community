// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-25T08:00:00Z';
const settings = (over: Record<string, unknown> = {}) => ({
  status: 'disabled',
  label: 'BastionOS',
  language: 'fr',
  recipients: [],
  cooldown_seconds: 300,
  daily_limit: 100,
  login_failure_threshold: 10,
  sent_today: 0,
  ...over,
});

function server(permissions: string[], initial = settings(), extra: ReturnType<typeof on>[] = []) {
  let st: Record<string, unknown> = initial;
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions } })),
    ...extra,
    on('GET', '/sms-alerts', () => ({ status: 200, body: st })),
    on('GET', /^\/sms-alerts\/deliveries/, () => ({
      status: 200,
      body: { items: [{ id: 'dl1', at, trigger: 'panic', recipient: 'Astreinte', phone: '+4179*****67', status: 'suppressed' }] },
    })),
    on('PATCH', '/sms-alerts', (c) => {
      const b = c.body as Record<string, unknown>;
      const recipients = ((b.recipients ?? st.recipients) as Record<string, unknown>[]).map((r, i) => ({ id: `r${String(i)}`, enabled: true, ...r }));
      st = { ...st, ...b, recipients, updated_at: at, ...(b.provider ? { provider: { ...(b.provider), has_secret: false } } : {}) };
      return { status: 200, body: st };
    }),
    on('PUT', '/sms-alerts/secret', () => {
      st = { ...st, provider: { ...(st.provider as object), has_secret: true } };
      return { status: 204 };
    }),
    on('POST', '/sms-alerts/test', () => ({ status: 200, body: { delivered: true, provider_id: 'SM1' } })),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

const writer = ['organization:read', 'installation:alerts:read', 'installation:alerts:write'];

describe('SMS alerts', () => {
  it('sets Twilio and a recipient, then its token, and sends a test', async () => {
    const calls = server(writer);
    const u = userEvent.setup();
    renderApp('/admin/sms-alerts');
    expect(await screen.findByRole('heading', { name: 'Alertes SMS' })).toBeInTheDocument();
    const form = await screen.findByRole('form', { name: 'Réglages des alertes SMS' });
    const save = within(form).getByRole('button', { name: /^enregistrer/i });
    await u.type(within(form).getByLabelText('Account SID'), `AC${'a'.repeat(32)}`);
    await u.type(within(form).getByLabelText('Expéditeur'), 'BastionOS');
    await u.click(within(form).getByRole('button', { name: '+ Ajouter un destinataire' }));
    await u.type(within(form).getByLabelText('Nom'), 'Astreinte');
    await u.type(within(form).getByLabelText('Numéro'), '079 123 45 67');
    expect(save).toBeDisabled(); // not E.164
    await u.clear(within(form).getByLabelText('Numéro'));
    await u.type(within(form).getByLabelText('Numéro'), '0041 79 123 45 67');
    await u.click(within(form).getByLabelText('Astreinte · Connexions'));
    await u.click(save);
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({
        provider: { kind: 'twilio', account: `AC${'a'.repeat(32)}`, sender: 'BastionOS' },
        label: 'BastionOS', language: 'fr', cooldown_seconds: 300, daily_limit: 100, login_failure_threshold: 10,
        recipients: [{ name: 'Astreinte', phone: '+41791234567', enabled: true,
          triggers: ['panic', 'command_alert', 'command_denied', 'session_terminated', 'audit_export_failing'] }],
      });
    });

    const state = await screen.findByRole('region', { name: 'État' });
    expect(await within(state).findByText(/secret manquant/)).toBeInTheDocument();
    await u.type(within(state).getByLabelText('Auth token Twilio'), 'tok');
    await u.click(within(state).getByRole('button', { name: 'Enregistrer le secret' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ secret: 'tok' });
    });
    await u.click(within(state).getByRole('button', { name: 'Envoyer un SMS de test' }));
    expect(await screen.findByText('Le fournisseur a accepté le message.')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ recipient_id: 'r0' });
    await u.click(within(state).getByRole('button', { name: 'Activer les alertes' }));
    await waitFor(() => {
      expect(calls.filter((c) => c.method === 'PATCH').at(-1)?.body).toEqual({ status: 'active' });
    });
  });

  it('builds an HTTPS gateway with a named header', async () => {
    const calls = server(writer);
    const u = userEvent.setup();
    renderApp('/admin/sms-alerts');
    const form = await screen.findByRole('form', { name: 'Réglages des alertes SMS' });
    await u.selectOptions(within(form).getByLabelText('Fournisseur'), 'http');
    await u.type(within(form).getByLabelText('Adresse'), 'http://sms.example.ch/send');
    await u.selectOptions(within(form).getByLabelText('Authentification'), 'header');
    await u.type(within(form).getByLabelText('Nom de l’en-tête'), 'X-API-Key');
    const save = within(form).getByRole('button', { name: /^enregistrer/i });
    expect(save).toBeDisabled(); // http:// beyond loopback
    await u.clear(within(form).getByLabelText('Adresse'));
    await u.type(within(form).getByLabelText('Adresse'), 'https://sms.example.ch/send');
    await u.click(save);
    await waitFor(() => {
      expect((calls.find((c) => c.method === 'PATCH')?.body as Record<string, unknown>).provider).toEqual({
        kind: 'http', url: 'https://sms.example.ch/send', body: 'json', template: '{"to": "{{to}}", "from": "{{from}}", "text": "{{message}}"}',
        auth: 'header', sender: '', header: 'X-API-Key', username: '',
      });
    });
  });

  it('shows the state and the log to a reader, without changes', async () => {
    server(['organization:read', 'installation:alerts:read'], settings({
      status: 'active', failing_since: at, last_error: 'HTTP 401', provider: { kind: 'twilio', account: `AC${'b'.repeat(32)}`, sender: '+41790000000', has_secret: true },
    }));
    renderApp('/admin/sms-alerts');
    expect(await screen.findByText('✕ en échec')).toBeInTheDocument();
    expect(await screen.findByText('+4179*****67')).toBeInTheDocument();
    expect(screen.getByText('retenu')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Désactiver les alertes' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^enregistrer/i })).not.toBeInTheDocument();
  });

  it('says which edition opens the alerts', async () => {
    server(writer, settings(), [
      on('GET', '/sms-alerts', () => ({
        status: 403,
        body: { type: 'about:blank', title: 'Edition required', status: 403, code: 'EDITION_REQUIRED', feature: 'sms-alerts', edition: 'standard' },
      })),
    ]);
    renderApp('/admin/sms-alerts');
    expect(await screen.findByText(/il faut l’édition/)).toBeInTheDocument();
  });
});
