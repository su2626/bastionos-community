// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { fakeServer, on, ORG, sessionInfo, type Call } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const now = new Date().toISOString();

function server(perms: string[], extra: Parameters<typeof fakeServer>[0] = []) {
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo() })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/modules`, () => ({ status: 200, body: { items: [{ id: 'access-workflow', entitled: true, configured: true }] } })),
    on('GET', new RegExp(`^${base}/approval-workflows`), () => ({ status: 200, body: { items: [] } })),
    ...extra,
  ]);
}

const posted = (calls: Call[], path: string) => calls.filter((c) => c.method === 'POST' && c.path === path);

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('access request notifications', () => {
  it('adds a Slack channel with its webhook, then tests it', async () => {
    let items: unknown[] = [];
    const calls = server(['access_requests:read', 'access_requests:configure'], [
      on('GET', `${base}/access-notification-channels`, () => ({ status: 200, body: { items } })),
      on('POST', `${base}/access-notification-channels`, (c) => {
        const ch = { ...(c.body as object), id: 'c-1', org_id: ORG.id, status: 'active', workflows: [], include_reason: true, config: { host: 'hooks.slack.com' },
          has_secret: true, created_at: now, updated_at: now, secret: undefined };
        items = [ch];
        return { status: 201, body: ch };
      }),
      on('POST', `${base}/access-notification-channels/c-1/test`, () => ({ status: 200, body: { ok: false, error: 'hooks.slack.com answered 404 no_service' } })),
    ]);
    const user = userEvent.setup();
    renderApp('/admin/approval-workflows');
    expect(await screen.findByText(/Aucun canal/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: '+ ajouter un canal' }));
    const form = screen.getByRole('form', { name: 'ajouter un canal' });
    await user.type(within(form).getByLabelText('nom'), 'Ops');
    const save = within(form).getByRole('button', { name: 'enregistrer ↵' });
    // A Slack channel needs its webhook address.
    expect(save).toBeDisabled();
    await user.type(within(form).getByLabelText('adresse du webhook'), 'http://hooks.slack.com/x');
    expect(save).toBeDisabled();
    await user.clear(within(form).getByLabelText('adresse du webhook'));
    await user.type(within(form).getByLabelText('adresse du webhook'), 'https://hooks.slack.com/services/T/B/x');
    await user.click(save);
    await waitFor(() => { expect(posted(calls, `${base}/access-notification-channels`)).toHaveLength(1); });
    expect(posted(calls, `${base}/access-notification-channels`)[0]?.body).toMatchObject({
      name: 'Ops', kind: 'slack', status: 'active', language: 'fr', events: ['pending', 'granted', 'denied'], secret: 'https://hooks.slack.com/services/T/B/x',
    });
    await user.click(await screen.findByRole('button', { name: 'tester' }));
    expect(await screen.findByText('Le test a échoué : hooks.slack.com answered 404 no_service')).toBeInTheDocument();
  });

  it('asks for the SMTP password or the signing key again when the destination changes', async () => {
    const ch = (over: object) => ({ org_id: ORG.id, status: 'active', language: 'fr', events: ['pending'], workflows: [], include_reason: true, has_secret: true,
      created_at: now, updated_at: now, ...over });
    server(['access_requests:read', 'access_requests:configure'], [
      on('GET', `${base}/access-notification-channels`, () => ({ status: 200, body: { items: [
        ch({ id: 'c-1', name: 'Mail', kind: 'email', config: { smtp_host: 'relay.example', smtp_port: 587, smtp_security: 'starttls', smtp_username: 'bastion',
          from: 'bastion@example.com', recipients: ['ops@example.com'] } }),
        ch({ id: 'c-2', name: 'ITSM', kind: 'webhook', config: { url: 'https://itsm.example/\u2026' } }),
      ] } })),
    ]);
    const again = 'La destination change : ressaisissez le secret.';
    const user = userEvent.setup();
    renderApp('/admin/approval-workflows');
    await user.click(await screen.findByText('Mail'));
    const mail = screen.getByRole('form', { name: 'Canal Mail' });
    const save = within(mail).getByRole('button', { name: 'enregistrer ↵' });
    await user.type(within(mail).getByLabelText('nom'), ' 2');
    expect(save).toBeEnabled();
    await user.type(within(mail).getByLabelText('serveur SMTP'), '.org');
    expect(within(mail).getByText(again)).toBeInTheDocument();
    expect(save).toBeDisabled();
    await user.type(within(mail).getByLabelText('mot de passe SMTP'), 'pw');
    expect(save).toBeEnabled();
    await user.click(screen.getByText('ITSM'));
    const hook = await screen.findByRole('form', { name: 'Canal ITSM' });
    expect(within(hook).getByRole('button', { name: 'enregistrer ↵' })).toBeEnabled();
    await user.type(within(hook).getByPlaceholderText('https://'), '/x');
    expect(within(hook).getByText(again)).toBeInTheDocument();
    expect(within(hook).getByRole('button', { name: 'enregistrer ↵' })).toBeDisabled();
  });
});

describe('a link to a request', () => {
  it('opens the request it names, ready to approve', async () => {
    const r = {
      id: 'r-9', org_id: ORG.id, status: 'pending', requester: { id: 'u-bob', name: 'bob' },
      account: { id: 'acc-1', username: 'root', asset_id: 'a-1', asset_name: 'srv-web', protocols: ['ssh'] },
      actions: ['connect'], reason: 'incident', duration_minutes: 120, workflow: { id: 'w-1', name: 'Prod' },
      stages: [{ name: 'Équipe', required: 1, status: 'pending', approvers: { users: [], groups: ['g-1'] }, decisions: [] }],
      current_stage: 0, created_at: now, expires_at: now, can_approve: true, can_cancel: false, can_revoke: false,
    };
    const calls = server([], [
      on('GET', new RegExp(`^${base}/access-requests\\?`), () => ({ status: 200, body: { items: [] } })),
      on('GET', `${base}/access-requests/r-9`, () => ({ status: 200, body: r })),
      on('POST', `${base}/access-requests/r-9/approve`, () => ({ status: 200, body: { ...r, status: 'approved', can_approve: false } })),
    ]);
    const user = userEvent.setup();
    renderApp(`/requests?org=${ORG.id}&request=r-9`);
    const detail = await screen.findByRole('region', { name: 'Demande d’accès à root@srv-web' });
    await user.click(within(detail).getByRole('button', { name: 'approuver' }));
    await waitFor(() => { expect(posted(calls, `${base}/access-requests/r-9/approve`)).toHaveLength(1); });
  });
});
