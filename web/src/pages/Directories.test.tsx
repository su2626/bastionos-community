// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createBody, fallbackList, guarded, splitFailure, updateBody, type Fields } from '../lib/directories';
import { fakeServer, on, ORG, sessionInfo } from '../test/server';
import { renderApp } from '../test/render';

const base = `/orgs/${ORG.id}`;
const at = '2026-11-18T08:00:00Z';
const dir = (over: Record<string, unknown> = {}) => ({
  id: 'd-corp',
  org_id: ORG.id,
  name: 'Corp',
  flavor: 'active_directory',
  url: 'ldaps://dc1.corp.example',
  fallback_urls: ['ldaps://dc2.corp.example'],
  start_tls: false,
  ca_pem: '',
  bind_dn: 'cn=sync,dc=corp',
  has_bind_secret: true,
  user_base_dn: 'dc=corp',
  user_filter: '(&(objectCategory=person)(objectClass=user))',
  group_base_dn: 'dc=corp',
  group_filter: '(objectClass=group)',
  id_attribute: 'objectGUID',
  username_attribute: 'sAMAccountName',
  display_name_attribute: 'displayName',
  email_attribute: 'mail',
  group_name_attribute: 'cn',
  member_attribute: 'member',
  create_groups: true,
  sync_interval_minutes: 60,
  status: 'active',
  last_error: '',
  created_at: at,
  updated_at: at,
  synchronized: false,
  active_users: 0,
  ...over,
});
const counts = (over: Record<string, number> = {}) => ({
  users_seen: 2,
  groups_seen: 1,
  created: 1,
  updated: 0,
  disabled: 0,
  enabled: 0,
  groups_created: 1,
  groups_linked: 0,
  members_added: 1,
  members_removed: 0,
  conflicts: 1,
  ...over,
});
const run = (over: Record<string, unknown> = {}) => ({
  id: 'r-1',
  directory_id: 'd-corp',
  dry_run: true,
  trigger: 'manual',
  status: 'ok',
  started_at: at,
  finished_at: at,
  counts: counts(),
  conflicts: [{ code: 'USERNAME_TAKEN', subject: 'uid=alice,ou=people,dc=corp' }],
  error: '',
  ...over,
});

function server({ dirs = [] as ReturnType<typeof dir>[], runs = [] as ReturnType<typeof run>[], perms = ['assets:read', 'directories:read', 'directories:write', 'groups:read'] } = {}) {
  let list = dirs;
  return fakeServer([
    on('GET', '/auth/session', () => ({ status: 200, body: sessionInfo({ preferences: { ui_theme: 'amber', terminal_theme: 'bastion', locale: 'fr', terminal_suggestions: true } }) })),
    on('GET', /^\/orgs\?/, () => ({ status: 200, body: { items: [ORG] } })),
    on('GET', `${base}/permissions`, () => ({ status: 200, body: { permissions: perms } })),
    on('GET', `${base}/directories`, () => ({ status: 200, body: { items: list } })),
    on('POST', `${base}/directories`, () => {
      list = [dir({ has_bind_secret: false })];
      return { status: 201, body: list[0] };
    }),
    on('PATCH', `${base}/directories/d-corp`, (c) => {
      const body = c.body as { url: string };
      list = [dir({ ...body, has_bind_secret: body.url === list[0]?.url })];
      return { status: 200, body: list[0] };
    }),
    on('PUT', `${base}/directories/d-corp/bind-secret`, () => {
      list = [dir()];
      return { status: 204 };
    }),
    on('POST', `${base}/directories/d-corp/test`, () => ({ status: 200, body: { ok: true, users: 2, groups: 1 } })),
    on('POST', `${base}/directories/d-corp/syncs`, (c) => {
      const body = (c.body ?? {}) as { dry_run?: boolean; force?: boolean };
      return { status: 200, body: run({ id: `r-${String(Date.now())}`, dry_run: body.dry_run ?? false }) };
    }),
    on('GET', /\/directories\/d-corp\/syncs/, () => ({ status: 200, body: { items: runs } })),
    on('GET', /\/directories\/d-corp\/groups/, (c) => {
      const q = new URL(c.path, 'http://x').searchParams.get('q') ?? '';
      const all = [
        { id: 'dg-1', dn: 'cn=linux-admins,dc=corp', name: 'linux-admins', group_id: 'g-ops', group_name: 'ops', present: true, members: 12 },
        { id: 'dg-2', dn: 'cn=dba,dc=corp', name: 'dba', present: false, members: 0 },
      ];
      return { status: 200, body: { items: all.filter((g) => g.name.includes(q)) } };
    }),
    on('PUT', /\/directories\/d-corp\/groups\/dg-\d/, () => ({ status: 200, body: {} })),
    on('DELETE', `${base}/directories/d-corp`, () => {
      const used = list[0]?.synchronized ?? false;
      const n = list[0]?.active_users ?? 0;
      list = [];
      return { status: 200, body: { retired: used, users_disabled: used ? n : 0 } };
    }),
    // Searched on the server: the field never holds every group.
    on('GET', /\/groups\?/, (c) => {
      const q = new URL(c.path, 'http://x').searchParams.get('q') ?? '';
      const all = [{ id: 'g-ops', org_id: ORG.id, name: 'ops', description: '', status: 'active', created_at: at, updated_at: at }, { id: 'g-dba', org_id: ORG.id, name: 'dba-team', description: '', status: 'active', created_at: at, updated_at: at }];
      return { status: 200, body: { items: all.filter((g) => g.name.includes(q)) } };
    }),
  ]);
}

beforeEach(() => {
  localStorage.setItem('bastionos.lang', 'fr');
});

afterEach(() => {
  localStorage.clear();
});

describe('directory helpers', () => {
  const fields: Fields = {
    name: ' Corp ', flavor: 'openldap', url: 'ldap://ldap.corp', fallback_urls: '', start_tls: false, ca_pem: '', bind_dn: 'cn=a', user_base_dn: 'dc=corp',
    user_filter: '', group_base_dn: '', group_filter: ' (objectClass=posixGroup) ', id_attribute: '', username_attribute: '', display_name_attribute: '',
    email_attribute: '', group_name_attribute: '', member_attribute: 'memberUid', create_groups: false, sync_interval_minutes: 0,
  };
  it('leaves empty settings to the flavor and runs StartTLS on ldap://', () => {
    expect(createBody(fields)).toEqual({
      name: 'Corp', flavor: 'openldap', url: 'ldap://ldap.corp', bind_dn: 'cn=a', user_base_dn: 'dc=corp', start_tls: true,
      create_groups: false, sync_interval_minutes: 0, group_filter: '(objectClass=posixGroup)', member_attribute: 'memberUid',
    });
  });
  it('sends the fallback servers one per line, and an empty list on update', () => {
    expect(fallbackList(' ldap://b.corp\n\n  ldap://c.corp:389 ')).toEqual(['ldap://b.corp', 'ldap://c.corp:389']);
    expect(createBody({ ...fields, fallback_urls: 'ldap://b.corp' }).fallback_urls).toEqual(['ldap://b.corp']);
    expect(updateBody(fields).fallback_urls).toEqual([]);
  });
  it('gives an empty group base the user base on update, as at creation', () => {
    expect(updateBody(fields).group_base_dn).toBe('dc=corp');
    expect(updateBody({ ...fields, group_base_dn: ' ou=groups,dc=corp ' }).group_base_dn).toBe('ou=groups,dc=corp');
  });
  it('reads the code of a failure and spots the guards', () => {
    expect(splitFailure('BIND_FAILED: refused: really')).toEqual({ code: 'BIND_FAILED', message: 'refused: really' });
    expect(guarded('MASS_DISABLE: nothing was changed')).toBe(true);
    expect(guarded('UNREACHABLE: down')).toBe(false);
  });
});

describe('directories', () => {
  it('creates a directory with its password, tests it, previews and runs it', async () => {
    const calls = server();
    const u = userEvent.setup();
    renderApp('/admin/directories');
    expect(await screen.findByRole('heading', { name: 'Annuaires' })).toBeInTheDocument();
    await u.click(await screen.findByRole('button', { name: '+ Nouvel annuaire' }));
    const form = screen.getByRole('form', { name: 'créer' });
    // The flavor's defaults show as placeholders.
    expect(within(form).getByLabelText('Filtre des utilisateurs')).toHaveAttribute('placeholder', '(&(objectCategory=person)(objectClass=user))');
    await u.type(within(form).getByLabelText('Nom'), 'Corp');
    await u.type(within(form).getByLabelText('Adresse'), 'ldaps://dc1.corp.example');
    await u.type(within(form).getByLabelText('Compte de lecture (DN)'), 'cn=sync,dc=corp');
    await u.type(within(form).getByLabelText('Mot de passe'), 'bind password');
    await u.type(within(form).getByLabelText('Base des utilisateurs'), 'dc=corp');
    await u.click(within(form).getByRole('button', { name: /créer/ }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT' && c.path.endsWith('/bind-secret'))?.body).toEqual({ password: 'bind password' });
    });
    expect(calls.find((c) => c.method === 'POST' && c.path === `${base}/directories`)?.body).toEqual({
      name: 'Corp', flavor: 'active_directory', url: 'ldaps://dc1.corp.example', bind_dn: 'cn=sync,dc=corp', user_base_dn: 'dc=corp',
      start_tls: false, create_groups: true, sync_interval_minutes: 60,
    });

    expect(await screen.findByText('Jamais exécuté. Testez la connexion, puis prévisualisez.')).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Tester la connexion' }));
    expect(await screen.findByText(/Connexion réussie : 2 utilisateur\(s\) et 1 groupe\(s\)/)).toBeInTheDocument();

    await u.click(screen.getByRole('button', { name: 'Prévisualiser' }));
    expect(await screen.findByText('Prévisualisation : ce qui changerait')).toBeInTheDocument();
    expect(screen.getByText('identifiant déjà pris par un utilisateur local (jamais lié par le nom)')).toBeInTheDocument();
    expect(calls.find((c) => c.method === 'POST' && c.path.endsWith('/syncs'))?.body).toEqual({ dry_run: true });

    await u.click(screen.getByRole('button', { name: 'Synchroniser maintenant' }));
    expect(await screen.findByText('Résultat de la synchronisation')).toBeInTheDocument();
  });

  it('offers to force a run a guard stopped, after a second click', async () => {
    const calls = server({
      dirs: [dir({ last_error: 'MASS_DISABLE: nothing was changed' })],
      runs: [run({ dry_run: false, status: 'failed', counts: counts({ conflicts: 0 }), conflicts: [], error: 'MASS_DISABLE: the run would disable more than half' })],
    });
    const u = userEvent.setup();
    renderApp('/admin/directories');
    expect(await screen.findByText(/Garde-fou : plus de la moitié/)).toBeInTheDocument();
    const force = screen.getByRole('button', { name: 'Forcer malgré le garde-fou' });
    await u.click(force);
    expect(calls.some((c) => c.method === 'POST' && c.path.endsWith('/syncs'))).toBe(false);
    await u.click(screen.getByRole('button', { name: 'Appliquer quand même ? Confirmer' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'POST' && c.path.endsWith('/syncs'))?.body).toEqual({ force: true });
    });
  });

  it('searches the directory groups on the server and maps them', async () => {
    const calls = server({ dirs: [dir({ last_success_at: at, last_run_at: at })] });
    const u = userEvent.setup();
    renderApp('/admin/directories?d=d-corp&tab=groups');
    expect(await screen.findByText('linux-admins')).toBeInTheDocument();
    expect(screen.getByText('hors périmètre')).toBeInTheDocument();

    await u.type(screen.getByRole('textbox', { name: 'nom du groupe' }), 'dba');
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'GET' && c.path.includes('/groups?') && c.path.includes('q=dba'))).toBe(true);
    });
    await waitFor(() => {
      expect(screen.queryByText('linux-admins')).not.toBeInTheDocument();
    });
    const pick = screen.getByRole('combobox', { name: 'groupe BastionOS pour dba' });
    await u.type(pick, 'dba-t');
    await waitFor(() => {
      expect(calls.some((c) => c.method === 'GET' && c.path.startsWith(`${base}/groups?`) && c.path.includes('q=dba-t'))).toBe(true);
    });
    await u.click(await screen.findByRole('option', { name: 'dba-team' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT' && c.path.endsWith('/groups/dg-2'))?.body).toEqual({ group_id: 'g-dba' });
    });

    await u.clear(screen.getByRole('textbox', { name: 'nom du groupe' }));
    await u.click(await screen.findByRole('button', { name: 'dissocier linux-admins' }));
    await waitFor(() => {
      expect(calls.find((c) => c.method === 'PUT' && c.path.endsWith('/groups/dg-1'))?.body).toEqual({});
    });
  });

  it('asks for the read account password again when the server changes, not for another setting', async () => {
    server({ dirs: [dir({ last_run_at: at })] });
    const u = userEvent.setup();
    renderApp('/admin/directories?d=d-corp&tab=settings');
    await u.click(await screen.findByRole('button', { name: 'Modifier' }));
    await u.type(screen.getByLabelText('Nom'), ' 2');
    await u.click(screen.getByRole('button', { name: /enregistrer/ }));
    expect(await screen.findByRole('button', { name: 'Modifier' })).toBeInTheDocument();
    expect(screen.queryByText('La destination change : ressaisissez le secret.')).not.toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Modifier' }));
    await u.clear(screen.getByLabelText('Adresse'));
    await u.type(screen.getByLabelText('Adresse'), 'ldaps://dc9.corp.example');
    await u.click(screen.getByRole('button', { name: /enregistrer/ }));
    expect(await screen.findByText('La destination change : ressaisissez le secret.')).toBeInTheDocument();
    expect(screen.getByLabelText(/Mot de passe/)).toHaveValue('');
  });

  it('shows an auditor the directory without any action', async () => {
    server({ dirs: [dir({ last_run_at: at })], perms: ['assets:read', 'directories:read'] });
    const u = userEvent.setup();
    renderApp('/admin/directories');
    expect(await screen.findByText('Jamais exécuté. Testez la connexion, puis prévisualisez.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Synchroniser maintenant' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '+ Nouvel annuaire' })).not.toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'Réglages' }));
    expect(screen.getByText('cn=sync,dc=corp')).toBeInTheDocument();
    expect(screen.getByText('Serveurs de secours')).toBeInTheDocument();
    expect(screen.getByText('ldaps://dc2.corp.example')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Modifier' })).not.toBeInTheDocument();
  });

  it('deletes a directory that ran, after saying what happens to its users', async () => {
    const calls = server({ dirs: [dir({ last_run_at: at, last_success_at: at, synchronized: true, active_users: 12 })] });
    const u = userEvent.setup();
    renderApp('/admin/directories?d=d-corp&tab=settings');
    expect(await screen.findByText(/ses utilisateurs \(12 actifs\) sont désactivés, pas supprimés/)).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'supprimer' }));
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    await u.click(screen.getByRole('button', { name: 'Supprimer et désactiver 12 utilisateur(s) ? Confirmer' }));
    expect(await screen.findByText('Annuaire supprimé : 12 utilisateur(s) désactivé(s), historique gardé.')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'DELETE').map((c) => c.path)).toEqual([`${base}/directories/d-corp`]);
    expect(await screen.findByText('Aucun annuaire. Ajoutez-en un pour synchroniser vos utilisateurs et groupes.')).toBeInTheDocument();
  });

  it('deletes a directory that never ran outright', async () => {
    server({ dirs: [dir()] });
    const u = userEvent.setup();
    renderApp('/admin/directories?d=d-corp&tab=settings');
    expect(await screen.findByText('Jamais exécuté : il est supprimé entièrement.')).toBeInTheDocument();
    await u.click(screen.getByRole('button', { name: 'supprimer' }));
    await u.click(screen.getByRole('button', { name: 'Supprimer l’annuaire ? Confirmer' }));
    expect(await screen.findByText('Annuaire supprimé.')).toBeInTheDocument();
  });
});
