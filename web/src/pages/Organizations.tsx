// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { GuestShares } from '../lib/shares';
import { useRef, useState } from 'react';
import { useSearchParams } from 'react-router';
import { Combo } from '../components/Combo';
import { Info } from '../components/Info';
import { DeleteButton, ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useDebounced } from '../lib/debounce';
import { useAllMemberships, useGroups, useMembers, useRemoveMember, type User } from '../lib/identities';
import { useDateFormat, useT } from '../lib/i18n';
import { useKeys } from '../lib/keys';
import { useAddExistingMember, useAllOrganizations, useCreateOrganization, useUpdateOrganization, useUserSearch, type Organization } from '../lib/orgs';
import { bindingKey, refBody, refName, roleRefs, rolesOfUser, useBindRole, useCustomRoles, useRoleBindings, useUnbindRole, type CustomRole, type HeldRole, type RoleBinding } from '../lib/roles';
import { useSession } from '../lib/session';

/*
 * Organizations of the installation (ADR-0004), for installation
 * administrators: create, rename, disable or re-enable one, and choose who
 * belongs to it with which role. Users are global: an existing account is
 * added, never created again.
 */

function matches(q: string, ...fields: (string | undefined)[]) {
  const s = q.trim().toLowerCase();
  return s === '' || fields.some((f) => f?.toLowerCase().includes(s));
}

function NewOrganization({ onDone }: { onDone: (id?: string) => void }) {
  const t = useT();
  const create = useCreateOrganization();
  const [slug, setSlug] = useState('');
  const [name, setName] = useState('');
  return (
    <form
      className="pn"
      aria-label={t('org.new')}
      onSubmit={(e) => {
        e.preventDefault();
        create.mutate({ slug: slug.trim(), display_name: name.trim() || slug.trim() }, { onSuccess: (o) => { onDone(o.id); } });
      }}
    >
      <div className="sec"><b>{t('org.new')}</b></div>
      <div className="form">
        <label htmlFor="no-slug" className="d">{t('org.slug')}</label>
        <input id="no-slug" className="box" required autoFocus maxLength={63} pattern="[a-z0-9]([a-z0-9-]*[a-z0-9])?" spellCheck={false} autoComplete="off" value={slug} onChange={(e) => { setSlug(e.target.value.toLowerCase()); }} />
        <span />
        <span className="f">{t('org.slugHint')}</span>
        <label htmlFor="no-name" className="d">{t('org.name')}</label>
        <input id="no-name" className="box" maxLength={200} value={name} placeholder={slug} onChange={(e) => { setName(e.target.value); }} />
        {create.isError && <div className="full"><ErrorLine error={create.error} /></div>}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={create.isPending}>{t('common.create')} ↵</button>
          <button className="btn" type="button" onClick={() => { onDone(); }}>{t('common.cancel')}</button>
        </div>
      </div>
    </form>
  );
}

/** Picks an active user of the installation, searched on the server as one types. */
function UserPicker({ id, exclude, onPick, disabled }: { id: string; exclude: Set<string>; onPick: (u: User) => void; disabled: boolean }) {
  const t = useT();
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useUserSearch(q);
  const users = (found.data?.items ?? []).filter((u) => !exclude.has(u.id));
  return (
    <Combo
      id={id}
      label={t('org.addUser')}
      placeholder={t('org.findUser')}
      // The e-mail is in the label: the field filters what the server found by what it shows.
      options={users.map((u) => ({ id: u.id, label: [u.username, u.display_name !== u.username ? u.display_name : '', u.email ?? ''].filter(Boolean).join(' · ') }))}
      onPick={(uid) => {
        const u = users.find((x) => x.id === uid);
        if (u) onPick(u);
      }}
      onSearch={setText}
      truncated={Boolean(found.data?.next_cursor)}
      disabled={disabled}
    />
  );
}

/** One member's role here: a select that binds or unbinds at once. */
function MemberRole({
  org,
  system,
  user,
  bindings,
  customs,
  canWrite,
  inherited,
}: {
  org: string;
  system: boolean;
  user: string;
  bindings: RoleBinding[];
  customs: CustomRole[];
  canWrite: boolean;
  /** The roles that come through the member's groups, shown beside their own. */
  inherited: HeldRole[];
}) {
  const t = useT();
  const bind = useBindRole(org);
  const unbind = useUnbindRole(org);
  const mine = bindings.filter((b) => b.user_id === user);
  const refs = roleRefs(customs);
  const held = refs.filter((r) => mine.some((b) => bindingKey(b) === r.key));
  const current = held[0]?.key ?? '';
  const busy = bind.isPending || unbind.isPending;
  const error = bind.error ?? unbind.error;
  // The selector gives one role; a member who holds several keeps them, and is changed on their own panel.
  const fromGroups = inherited.filter((h) => h.via.length > 0 && !held.some((r) => r.key === h.ref.key));
  if (!canWrite || held.length > 1) {
    return (
      <span className={held.length > 0 ? 'hi' : 'f'} title={canWrite ? t('role.several') : undefined}>
        {held.map((r) => refName(t, r, system)).join(', ') || (fromGroups.length > 0 ? '' : '—')}
      </span>
    );
  }
  return (
    <>
      <select
        className="box"
        aria-label={t('role.role')}
        value={current}
        disabled={busy}
        onChange={(e) => {
          const next = refs.find((r) => r.key === e.target.value);
          // One role at a time here. The new one is given before the old
          // one is taken away: an administrator who lowers their own role
          // could no longer give anything after the removal.
          void (async () => {
            try {
              if (next && !mine.some((b) => bindingKey(b) === next.key)) await bind.mutateAsync({ ...refBody(next), user_id: user });
              for (const b of mine) if (bindingKey(b) !== next?.key) await unbind.mutateAsync(b.id);
            } catch {
              // The mutation holds the error, shown under the selector.
            }
          })();
        }}
      >
        <option value="">{t('role.none')}</option>
        {refs.map((r) => (
          <option key={r.key} value={r.key}>{refName(t, r, system)}</option>
        ))}
      </select>
      {error && <ErrorLine error={error} />}
    </>
  );
}

/** The roles a member holds through their groups and not on their own, beside their name. */
function ViaGroups({ inherited, bindings, user, system }: { inherited: HeldRole[]; bindings: RoleBinding[]; user: string; system: boolean }) {
  const t = useT();
  const own = new Set(bindings.filter((b) => b.user_id === user).map(bindingKey));
  const text = inherited
    .filter((h) => h.via.length > 0 && !own.has(h.ref.key))
    .map((h) => `${refName(t, h.ref, system)} (${t('role.byGroup')} ${h.via.map((g) => g.name).join(', ')})`)
    .join(', ');
  if (text === '') return null;
  return (
    <span className="f via" title={text}>
      {text}
    </span>
  );
}

function OrganizationPanel({ org }: { org: Organization }) {
  const t = useT();
  const fmt = useDateFormat();
  const { permissions } = useSession();
  const write = permissions.has('installation:organizations:write');
  const usersWrite = permissions.has('installation:users:write');
  const update = useUpdateOrganization();
  const members = useMembers(org.id);
  const roles = useRoleBindings(org.id, true);
  const customs = useCustomRoles(org.id, true).data?.items ?? [];
  const add = useAddExistingMember(org.id);
  const remove = useRemoveMember(org.id);
  const [, setParams] = useSearchParams();
  const [name, setName] = useState(org.display_name);
  const [role, setRole] = useState('');
  const refs = roleRefs(customs);
  const [q, setQ] = useState('');
  const list = (members.data?.items ?? []).filter((u) => matches(q, u.username, u.display_name, u.email)).sort((a, b) => a.username.localeCompare(b.username));
  const shown = list.slice(0, 200);
  const bindings = roles.data?.items ?? [];
  const groups = useGroups(org.id).data?.items ?? [];
  const { byGroup } = useAllMemberships(org.id, groups);
  return (
    <section className="pn idn-panel" aria-label={org.slug}>
      <div className="sec">
        <b>{org.display_name}</b>
        <span className="d">{org.slug}</span>
        <StatusLabel status={org.status} />
        {org.is_system && <Info text={t('org.systemHint')} />}
        <span className="r">
          <button type="button" className="btn" onClick={() => { setParams({}, { replace: true }); }} aria-label={t('common.close')}>×</button>
        </span>
      </div>
      <div className="kv">
        <span className="d">{t('idn.created')}</span>
        <span>{fmt.dateTime(org.created_at)}</span>
      </div>
      {write && (
        <form
          className="form"
          aria-label={t('org.edit')}
          onSubmit={(e) => {
            e.preventDefault();
            update.mutate({ id: org.id, body: { display_name: name.trim() } });
          }}
        >
          <label htmlFor="eo-name" className="d">{t('org.name')}</label>
          <input id="eo-name" className="box" required maxLength={200} value={name} onChange={(e) => { setName(e.target.value); }} />
          <span />
          <label className="check">
            <input
              type="checkbox"
              checked={org.session_watermark}
              disabled={update.isPending}
              onChange={(e) => { update.mutate({ id: org.id, body: { session_watermark: e.target.checked } }); }}
            />
            {t('org.watermark')} <Info text={t('org.watermarkHint')} />
          </label>
          <label htmlFor="eo-guests" className="d">{t('org.guestShares')} <Info text={t('org.guestSharesHint')} /></label>
          <select
            id="eo-guests"
            className="box"
            value={org.guest_shares}
            disabled={update.isPending}
            onChange={(e) => { update.mutate({ id: org.id, body: { guest_shares: e.target.value as GuestShares } }); }}
          >
            {(['control', 'observe', 'off'] as const).map((g) => (
              <option key={g} value={g}>{t(`org.guestShares.${g}`)}</option>
            ))}
          </select>
          {update.isError && <div className="full"><ErrorLine error={update.error} /></div>}
          <div className="full actions">
            <button className="btn pri" type="submit" disabled={update.isPending || name.trim() === org.display_name || name.trim() === ''}>{t('common.save')}</button>
            {!org.is_system && (
              <button
                className="btn"
                type="button"
                disabled={update.isPending}
                onClick={() => { update.mutate({ id: org.id, body: { status: org.status === 'active' ? 'disabled' : 'active' } }); }}
              >
                {org.status === 'active' ? t('idn.disable') : t('idn.enable')}
              </button>
            )}
            {org.status !== 'active' && <span className="f">{t('org.disabledHint')}</span>}
          </div>
        </form>
      )}
      <div className="sec pad-top">
        <b>{t('idn.members')}</b>
        <span className="d">{members.data ? members.data.items.length : '·'}</span>
      </div>
      {usersWrite && (
        <div className="org-add">
          <div className="roles" role="radiogroup" aria-label={t('org.roleOnAdd')}>
            {[undefined, ...refs].map((r) => (
              <label key={r?.key ?? 'none'} className="role-row">
                <input type="radio" name={`add-role-${org.id}`} checked={role === (r?.key ?? '')} onChange={() => { setRole(r?.key ?? ''); }} />
                <b>{r ? refName(t, r, org.is_system) : t('role.none')}</b>
              </label>
            ))}
          </div>
          <UserPicker
            id={`add-user-${org.id}`}
            exclude={new Set((members.data?.items ?? []).map((u) => u.id))}
            disabled={add.isPending}
            onPick={(u) => {
              const chosen = refs.find((r) => r.key === role);
              add.mutate({ user: u.id, ...(chosen ? { role: refBody(chosen) } : {}) });
            }}
          />
          {add.isError && <ErrorLine error={add.error} />}
        </div>
      )}
      {(members.data?.items.length ?? 0) > 10 && (
        <div className="filter">
          <span aria-hidden="true">/</span>
          <input value={q} onChange={(e) => { setQ(e.target.value); }} placeholder={t('idn.filterUsers')} aria-label={t('org.filterMembers')} maxLength={200} />
          <span className="d">{t('idn.count', { n: list.length })}</span>
        </div>
      )}
      {members.isError && <ErrorLine error={members.error} />}
      {members.isPending ? (
        <Loading />
      ) : list.length === 0 ? (
        <p className="f">{t('idn.noMembers')}</p>
      ) : (
        <ul className="idn-members org-members">
          {shown.map((u) => (
            <li key={u.id}>
              <span className="b">{u.username}</span>
              <span className="d">{u.display_name}</span>
              <ViaGroups inherited={rolesOfUser(u.id, bindings, groups, byGroup, customs)} bindings={bindings} user={u.id} system={org.is_system} />
              <span className="r">
                <MemberRole org={org.id} system={org.is_system} user={u.id} bindings={bindings} customs={customs} canWrite={usersWrite} inherited={rolesOfUser(u.id, bindings, groups, byGroup, customs)} />
              </span>
              {usersWrite && (
                <DeleteButton
                  label={t('org.removeMember')}
                  confirm={t('org.removeConfirm', { user: u.username, org: org.slug })}
                  busy={remove.isPending}
                  onDelete={() => { remove.mutate(u.id); }}
                />
              )}
            </li>
          ))}
        </ul>
      )}
      {list.length > shown.length && <p className="f">{t('org.more', { n: list.length - shown.length })}</p>}
      {remove.isError && <ErrorLine error={remove.error} />}
    </section>
  );
}

export function OrganizationsPage() {
  const t = useT();
  const { permissions } = useSession();
  const write = permissions.has('installation:organizations:write');
  const [params, setParams] = useSearchParams();
  const orgs = useAllOrganizations();
  const [q, setQ] = useState('');
  const filterRef = useRef<HTMLInputElement>(null);
  const all = orgs.data?.items ?? [];
  const shown = all.filter((o) => matches(q, o.slug, o.display_name)).sort((a, b) => Number(b.is_system) - Number(a.is_system) || a.slug.localeCompare(b.slug));
  const creating = params.get('new') === '1' && write;
  const selected = all.find((o) => o.id === params.get('o'));
  const open = (id: string) => { setParams({ o: id }, { replace: true }); };

  useKeys({
    '/': () => filterRef.current?.focus(),
    ...(write ? { n: () => { setParams({ new: '1' }, { replace: true }); } } : {}),
    Escape: () => { setParams({}, { replace: true }); },
  });

  return (
    <>
      <div className="head">
        <h1>{t('org.title')}</h1>
        <span className="d">{t('org.sub')}</span>
        {write && (
          <span className="r actions">
            <button className="btn pri" type="button" onClick={() => { setParams({ new: '1' }, { replace: true }); }}>+ {t('org.new')}</button>
          </span>
        )}
      </div>
      {creating && <NewOrganization onDone={(id) => { setParams(id ? { o: id } : {}, { replace: true }); }} />}
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input ref={filterRef} value={q} onChange={(e) => { setQ(e.target.value); }} placeholder={t('org.filter')} aria-label={t('org.filter')} maxLength={200} />
        <span className="d">{t('idn.count', { n: shown.length })}</span>
      </div>
      {orgs.isError && <ErrorLine error={orgs.error} />}
      {orgs.isPending ? (
        <Loading />
      ) : (
        <div className={selected ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('idn.state')}</th>
                  <th>{t('org.slug')}</th>
                  <th>{t('org.name')}</th>
                </tr>
              </thead>
              <tbody>
                {shown.length === 0 && (
                  <tr><td colSpan={3} className="empty">{t('idn.noMatch')}</td></tr>
                )}
                {shown.map((o) => (
                  <tr key={o.id} className={`row${o.id === selected?.id ? ' sel' : ''}`} aria-selected={o.id === selected?.id} onClick={() => { open(o.id); }}>
                    <td><StatusLabel status={o.status} /></td>
                    <td>
                      <a className="b" href={`?o=${o.id}`} onClick={(e) => { e.preventDefault(); open(o.id); }}>{o.slug}</a>
                      {o.is_system && <span className="tag">{t('org.system')}</span>}
                    </td>
                    <td>{o.display_name}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selected && <OrganizationPanel key={selected.id + selected.updated_at} org={selected} />}
        </div>
      )}
      <div className="keys">
        <span><kbd>/</kbd>{t('keys.filter')}</span>
        {write && <span><kbd>n</kbd>{t('org.new')}</span>}
        <span><kbd>esc</kbd>{t('common.close')}</span>
      </div>
    </>
  );
}
