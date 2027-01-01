// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useRef, useState, type SyntheticEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { Combo } from '../components/Combo';
import { IconBtn } from '../components/Icon';
import { Info } from '../components/Info';
import { Choice, Panel, PanelFoot, Part } from '../components/Panel';
import { DeleteButton, ErrorLine, Loading, StatusLabel } from '../components/ui';
import {
  groupsOf,
  manualMember,
  useAllMemberships,
  useCreateGroup,
  useCreateMember,
  useGroupMember,
  useGroups,
  useMembers,
  useRemoveMember,
  useSetExternal,
  useSetPassword,
  useUpdateGroup,
  type Group,
  type GroupMembership,
  type User,
} from '../lib/identities';
import { ApiError } from '../lib/http';
import { useDateFormat, useT } from '../lib/i18n';
import { useKeys } from '../lib/keys';
import {
  ROLES,
  bindingKey,
  refBody,
  refHint,
  refName,
  roleLabel,
  roleRefs,
  rolesOfGroup,
  rolesOfUser,
  useBindRole,
  useCustomRoles,
  useRoleBindings,
  useUnbindRole,
  type CustomRole,
  type RoleBinding,
} from '../lib/roles';
import { useUserOrganizations } from '../lib/orgs';
import { useSession } from '../lib/session';
import { EffectiveAccess } from './EffectiveAccess';

/*
 * Users and groups of the organization (EP-IAM-01): who may sign in, and
 * the groups access policies are written for. Both layouts show the same
 * pages; the classic skin restyles them.
 */

function usePerms() {
  const { org, permissions, session } = useSession();
  const has = (p: string) => permissions.has(p);
  return {
    org: org?.id ?? '',
    me: session.user.id,
    membersWrite: has('members:write') || has('installation:users:write'),
    groupsRead: has('groups:read') || has('installation:organizations:read'),
    groupsWrite: has('groups:write') || has('installation:organizations:write'),
    rolesRead: has('roles:read') || has('installation:organizations:read'),
    rolesWrite: has('roles:write') || has('installation:organizations:write'),
    // In the system organization the roles reach the whole installation.
    system: org?.is_system ?? false,
    installUsersRead: has('installation:users:read'),
    policiesRead: has('policies:read'),
  };
}

function matches(q: string, ...fields: (string | undefined)[]) {
  const s = q.trim().toLowerCase();
  return s === '' || fields.some((f) => f?.toLowerCase().includes(s));
}

function NewUser({ org, system, canGrant, onDone }: { org: string; system: boolean; canGrant: boolean; onDone: (id?: string) => void }) {
  const t = useT();
  const create = useCreateMember(org);
  const bind = useBindRole(org);
  const refs = roleRefs(useCustomRoles(org, canGrant).data?.items);
  const [username, setUsername] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('');
  // Set once the user exists but the role was refused: the form stays open to say so.
  const [created, setCreated] = useState<string | undefined>();
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    create.mutate(
      {
        body: { username: username.trim(), display_name: name.trim() || username.trim(), ...(email.trim() ? { email: email.trim() } : {}) },
        password,
      },
      {
        onSuccess: (u) => {
          const chosen = refs.find((r) => r.key === role);
          if (!chosen) {
            onDone(u.id);
            return;
          }
          // The user exists either way: a refused role stays on screen until the operator moves on.
          bind.mutate({ ...refBody(chosen), user_id: u.id }, { onSuccess: () => { onDone(u.id); }, onError: () => { setCreated(u.id); } });
        },
      },
    );
  };
  return (
    <form className="pn" onSubmit={submit} aria-label={t('idn.newUser')}>
      <div className="sec">
        <b>{t('idn.newUser')}</b>
      </div>
      <div className="form">
        <label htmlFor="nu-username" className="d">{t('idn.username')}</label>
        <input id="nu-username" className="box" required autoFocus maxLength={128} pattern="[A-Za-z0-9][A-Za-z0-9._@\-]*" spellCheck={false} autoComplete="off" value={username} onChange={(e) => { setUsername(e.target.value); }} />
        <label htmlFor="nu-name" className="d">{t('idn.displayName')}</label>
        <input id="nu-name" className="box" maxLength={200} value={name} placeholder={username} onChange={(e) => { setName(e.target.value); }} />
        <label htmlFor="nu-email" className="d">{t('idn.email')}</label>
        <input id="nu-email" className="box" type="email" maxLength={320} value={email} onChange={(e) => { setEmail(e.target.value); }} />
        <span className="d">
          <label htmlFor="nu-password">{t('idn.password')}</label> <Info text={t('idn.passwordHint')} />
        </span>
        <input id="nu-password" className="box" type="password" autoComplete="new-password" minLength={12} maxLength={256} value={password} onChange={(e) => { setPassword(e.target.value); }} />
        {canGrant && (
          <>
            <span className="d" id="nu-role">{t('role.role')}</span>
            <div className="roles" role="radiogroup" aria-labelledby="nu-role">
              {[undefined, ...refs].map((r) => (
                <Choice
                  key={r?.key ?? 'none'}
                  type="radio"
                  group="nu-role"
                  value={r?.key ?? ''}
                  checked={role === (r?.key ?? '')}
                  onChange={() => { setRole(r?.key ?? ''); }}
                  name={r ? refName(t, r, system) : t('role.none')}
                  info={r ? refHint(t, r, system) : t('role.none.hint')}
                />
              ))}
            </div>
          </>
        )}
        {create.isError && (
          <div className="full">
            <ErrorLine error={create.error} />
            {create.error instanceof ApiError && create.error.code === 'PASSWORD_REJECTED' && <p className="f">{t('idn.createdNoPassword')}</p>}
          </div>
        )}
        {created && bind.isError && (
          <div className="full" role="alert">
            <p className="hi">{t('role.refusedAfterCreate')}</p>
            <ErrorLine error={bind.error} />
          </div>
        )}
        <div className="full actions">
          {created ? (
            <button className="btn pri" type="button" onClick={() => { onDone(created); }}>{t('role.openCreated')}</button>
          ) : (
            <>
              <button className="btn pri" type="submit" disabled={create.isPending || bind.isPending}>{t('common.create')} ↵</button>
              <button className="btn" type="button" onClick={() => { onDone(); }}>{t('common.cancel')}</button>
            </>
          )}
        </div>
      </div>
    </form>
  );
}

function PasswordForm({ org, user }: { org: string; user: User }) {
  const t = useT();
  const set = useSetPassword(org);
  const [password, setPassword] = useState('');
  return (
    <form
      className="inline-form"
      aria-label={t('idn.setPassword')}
      onSubmit={(e) => {
        e.preventDefault();
        set.mutate({ user: user.id, password }, { onSuccess: () => { setPassword(''); } });
      }}
    >
      <input className="box" aria-label={t('idn.newPassword')} placeholder={t('idn.newPassword')} type="password" autoComplete="new-password" required minLength={12} maxLength={256} value={password} onChange={(e) => { setPassword(e.target.value); set.reset(); }} />
      <button className="btn" type="submit" disabled={set.isPending || password === ''}>{t('idn.setPassword')}</button>
      {set.isError && <div className="full"><ErrorLine error={set.error} /></div>}
      {set.isSuccess && <p className="full go" role="status">{t('idn.passwordSet')}</p>}
    </form>
  );
}

/**
 * The groups of a user: those it is in, as chips (a membership kept by the
 * directory sync is shown, not removable), and a search field to join one
 * more, so that hundreds of groups stay usable.
 */
function GroupChecks({ org, user, groups, byGroup, canWrite }: { org: string; user: string; groups: Group[]; byGroup: Map<string, GroupMembership[]>; canWrite: boolean }) {
  const t = useT();
  const toggle = useGroupMember(org);
  if (groups.length === 0) return <p className="f">{t('idn.noGroups')}</p>;
  const isMember = (g: Group) => (byGroup.get(g.id) ?? []).some((m) => m.user_id === user);
  const mine = groups.filter(isMember).sort((a, b) => a.name.localeCompare(b.name));
  const others = groups
    .filter((g) => !isMember(g))
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((g) => ({ id: g.id, label: g.status === 'active' ? g.name : `${g.name} (${t('status.disabled')})` }));
  return (
    <div className="picks" role="group" aria-label={t('idn.groups')}>
      {mine.length === 0 && <span className="f">{t('idn.inNoGroup')}</span>}
      {mine.map((g) => {
        const manual = manualMember(user, g.id, byGroup);
        const label = g.status === 'active' ? g.name : `${g.name} (${t('status.disabled')})`;
        // A directory membership is kept by the directory sync: shown, not editable.
        return canWrite && manual ? (
          <button key={g.id} type="button" className="tag pick" disabled={toggle.isPending} aria-label={t('idn.leaveGroup', { group: g.name })} onClick={() => { toggle.mutate({ group: g.id, user, on: false }); }}>
            {label} ×
          </button>
        ) : (
          <span key={g.id} className="tag" title={manual ? undefined : t('idn.fromDirectory')}>
            {label}
          </span>
        );
      })}
      {canWrite && others.length > 0 && (
        <Combo id={`groups-${user}`} label={t('idn.joinGroup')} placeholder={t('idn.joinGroup')} options={others} disabled={toggle.isPending} onPick={(g) => { toggle.mutate({ group: g, user, on: true }); }} />
      )}
      {toggle.isError && <ErrorLine error={toggle.error} />}
    </div>
  );
}

/**
 * The administrative roles of a user: those given to them (editable with
 * roles:write) and those that come from their groups (changed on the group).
 */
function UserRoles({
  org,
  system,
  user,
  held,
  customs,
  canWrite,
  external,
}: {
  org: string;
  system: boolean;
  user: string;
  held: ReturnType<typeof rolesOfUser>;
  customs: CustomRole[];
  canWrite: boolean;
  external: boolean;
}) {
  const t = useT();
  const bind = useBindRole(org);
  const unbind = useUnbindRole(org);
  const busy = bind.isPending || unbind.isPending;
  const error = bind.error ?? unbind.error;
  return (
    <div className="roles" role="group" aria-label={t('role.roles')}>
      {external && <p className="f">{t('idn.externalRoles')}</p>}
      {!external && !canWrite && held.length === 0 && <p className="f">{t('role.noneHeld')}</p>}
      {!external && roleRefs(customs).map((ref) => {
        const h = held.find((x) => x.ref.key === ref.key);
        if (!canWrite && !h) return null;
        return (
          <Choice
            key={ref.key}
            type="checkbox"
            checked={h?.direct !== undefined}
            disabled={!canWrite || busy}
            onChange={(e) => {
              if (e.target.checked) bind.mutate({ ...refBody(ref), user_id: user });
              else if (h?.direct) unbind.mutate(h.direct.id);
            }}
            name={refName(t, ref, system)}
            note={h && h.via.length > 0 ? t('role.via', { groups: h.via.map((g) => g.name).join(', ') }) : undefined}
            info={refHint(t, ref, system)}
          />
        );
      })}
      {error && <ErrorLine error={error} />}
    </div>
  );
}

/** The administrative roles given to a group: every active member holds them. */
function GroupRoles({
  org,
  system,
  group,
  bindings,
  customs,
  canWrite,
}: {
  org: string;
  system: boolean;
  group: string;
  bindings: RoleBinding[];
  customs: CustomRole[];
  canWrite: boolean;
}) {
  const t = useT();
  const bind = useBindRole(org);
  const unbind = useUnbindRole(org);
  const busy = bind.isPending || unbind.isPending;
  const error = bind.error ?? unbind.error;
  return (
    <div className="roles" role="group" aria-label={t('role.roles')}>
      {!canWrite && bindings.length === 0 && <p className="f">{t('role.groupNone')}</p>}
      {roleRefs(customs).map((ref) => {
        const b = bindings.find((x) => bindingKey(x) === ref.key);
        if (!canWrite && !b) return null;
        return (
          <Choice
            key={ref.key}
            type="checkbox"
            checked={b !== undefined}
            disabled={!canWrite || busy}
            onChange={(e) => {
              if (e.target.checked) bind.mutate({ ...refBody(ref), group_id: group });
              else if (b) unbind.mutate(b.id);
            }}
            name={refName(t, ref, system)}
            info={refHint(t, ref, system)}
          />
        );
      })}
      {error && <ErrorLine error={error} />}
    </div>
  );
}

/**
 * Every organization of a user with their role in each, for installation
 * administrators: one account, a role per organization. Roles are changed
 * on the organization's page.
 */
function UserOrganizations({ user }: { user: string }) {
  const t = useT();
  const orgs = useUserOrganizations(user);
  if (orgs.isPending) return <Loading />;
  if (orgs.isError) return <ErrorLine error={orgs.error} />;
  return (
    <ul className="idn-members" aria-label={t('org.ofUser')}>
      {orgs.data.items.map((m) => {
        const sys = m.organization.is_system;
        const byGroup = (name: string) => `${name} (${t('role.byGroup')})`;
        const roles = [
          ...ROLES.filter((r) => m.roles.includes(r) || m.group_roles.includes(r)).map((r) => (m.roles.includes(r) ? t(roleLabel(r, sys)) : byGroup(t(roleLabel(r, sys))))),
          ...m.custom_roles,
          ...m.group_custom_roles.filter((n) => !m.custom_roles.includes(n)).map(byGroup),
        ];
        return (
          <li key={m.organization.id}>
            <Link className="b" to={`/admin/organizations?o=${m.organization.id}`}>{m.organization.slug}</Link>
            <span className="d">{m.organization.display_name}</span>
            <span className={`r ${roles.length > 0 ? 'hi' : 'f'}`}>
              {roles.length === 0 ? t('role.none') : roles.join(', ')}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

function UserPanel({ user, groups, byGroup, bindings }: { user: User; groups: Group[]; byGroup: Map<string, GroupMembership[]>; bindings?: RoleBinding[] }) {
  const t = useT();
  const fmt = useDateFormat();
  const p = usePerms();
  const remove = useRemoveMember(p.org);
  const setExternal = useSetExternal(p.org);
  const customs = useCustomRoles(p.org, p.rolesRead).data?.items ?? [];
  const [, setParams] = useSearchParams();
  const external = user.external === true;
  const editsExternal = !p.system && p.membersWrite && p.rolesWrite;
  const close = () => { setParams({}, { replace: true }); };
  return (
    <Panel label={user.username} title={user.display_name} sub={user.username} state={<StatusLabel status={user.status} />} onClose={close}>
      <Part>
        <div className="kv">
          <span>{t('idn.email')}</span>
          <span>{user.email ?? '—'}</span>
          <span>{t('idn.created')}</span>
          <span>{fmt.dateTime(user.created_at)}</span>
          {!p.system && !editsExternal && (
            <>
              <span>{t('idn.access')}</span>
              <span className={external ? 'hi' : undefined}>{t(external ? 'idn.external' : 'idn.internal')}</span>
            </>
          )}
        </div>
        {editsExternal && (
          <Choice
            type="checkbox"
            checked={external}
            disabled={setExternal.isPending}
            onChange={(e) => { setExternal.mutate({ user: user.id, external: e.target.checked }); }}
            name={t('idn.externalSet')}
            info={t('idn.externalHint')}
          />
        )}
        {setExternal.isError && <ErrorLine error={setExternal.error} />}
      </Part>
      {p.groupsRead && (
        <Part title={t('idn.groups')}>
          <GroupChecks org={p.org} user={user.id} groups={groups} byGroup={byGroup} canWrite={p.groupsWrite} />
        </Part>
      )}
      {p.rolesRead && bindings && (
        <Part title={t('role.roles')}>
          <UserRoles org={p.org} system={p.system} user={user.id} held={rolesOfUser(user.id, bindings, groups, byGroup, customs)} customs={customs} canWrite={p.rolesWrite} external={external} />
        </Part>
      )}
      {p.policiesRead && (
        <Part title={t('eff.title')} info={t('eff.info')}>
          <EffectiveAccess key={user.id} org={p.org} user={user.id} />
        </Part>
      )}
      {p.installUsersRead && (
        <Part title={t('org.ofUser')}>
          <UserOrganizations user={user.id} />
        </Part>
      )}
      {p.membersWrite && (
        <Part title={t('idn.password')} info={user.id === p.me ? t('idn.passwordSelf') : t('idn.passwordEffect')}>
          <PasswordForm key={user.id} org={p.org} user={user} />
        </Part>
      )}
      {p.membersWrite && user.id !== p.me && (
        <PanelFoot>
          <DeleteButton
            label={t('idn.remove')}
            confirm={t('idn.removeConfirm', { user: user.username })}
            busy={remove.isPending}
            onDelete={() => { remove.mutate(user.id, { onSuccess: close }); }}
          />
          <Info text={t('idn.removeHint')} />
          {remove.isError && <ErrorLine error={remove.error} />}
        </PanelFoot>
      )}
    </Panel>
  );
}

export function UsersPage() {
  const t = useT();
  const p = usePerms();
  const [params, setParams] = useSearchParams();
  const members = useMembers(p.org, p.org !== '');
  const groups = useGroups(p.org, p.org !== '' && p.groupsRead);
  const groupList = groups.data?.items ?? [];
  const { byGroup } = useAllMemberships(p.org, groupList);
  const roles = useRoleBindings(p.org, p.rolesRead);
  const bindings = roles.data?.items;
  const customs = useCustomRoles(p.org, p.rolesRead).data?.items ?? [];
  const [q, setQ] = useState('');
  const filterRef = useRef<HTMLInputElement>(null);
  const creating = params.get('new') === '1' && p.membersWrite;
  const selectedId = params.get('u') ?? '';
  const [noGroup, setNoGroup] = useState(false);
  const inGroups = new Set([...byGroup.values()].flatMap((ms) => ms.map((m) => m.user_id)));
  const ungrouped = (members.data?.items ?? []).filter((u) => !inGroups.has(u.id)).length;
  const users = (members.data?.items ?? []).filter((u) => matches(q, u.username, u.display_name, u.email) && (!noGroup || !inGroups.has(u.id)));
  const selected = (members.data?.items ?? []).find((u) => u.id === selectedId);
  const open = (id: string) => { setParams({ u: id }, { replace: true }); };

  useKeys({
    '/': () => filterRef.current?.focus(),
    ...(p.membersWrite ? { n: () => { setParams({ new: '1' }, { replace: true }); } } : {}),
    Escape: () => { setParams({}, { replace: true }); },
  });

  return (
    <>
      <div className="head">
        <h1>{t('idn.users')}</h1>
        <span className="d">{t('idn.usersSub')}</span>
        {p.membersWrite && (
          <span className="r actions">
            <button className="btn pri" type="button" onClick={() => { setParams({ new: '1' }, { replace: true }); }}>+ {t('idn.newUser')}</button>
          </span>
        )}
      </div>
      {creating && <NewUser org={p.org} system={p.system} canGrant={p.rolesWrite} onDone={(id) => { setParams(id ? { u: id } : {}, { replace: true }); }} />}
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input ref={filterRef} value={q} onChange={(e) => { setQ(e.target.value); }} placeholder={t('idn.filterUsers')} aria-label={t('idn.filterUsers')} maxLength={200} />
        {p.groupsRead && ungrouped > 0 && (
          <button type="button" className={`tab${noGroup ? ' on' : ''}`} aria-pressed={noGroup} title={t('idn.noGroupHint')} onClick={() => { setNoGroup(!noGroup); }}>
            {t('idn.noGroup')} {ungrouped}
          </button>
        )}
        <span className="d">{t('idn.count', { n: users.length })}</span>
      </div>
      {members.isError && <ErrorLine error={members.error} />}
      {members.isPending ? (
        <Loading />
      ) : (
        <div className={selected ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('idn.state')}</th>
                  <th>{t('idn.username')}</th>
                  <th>{t('idn.displayName')}</th>
                  <th>{t('idn.email')}</th>
                  {p.rolesRead && <th>{t('role.role')}</th>}
                  {p.groupsRead && <th>{t('idn.groups')}</th>}
                </tr>
              </thead>
              <tbody>
                {users.length === 0 && (
                  <tr><td colSpan={6} className="empty">{t('idn.noUser')}</td></tr>
                )}
                {users.map((u) => (
                  <tr key={u.id} className={`row${u.id === selectedId ? ' sel' : ''}`} aria-selected={u.id === selectedId} onClick={() => { open(u.id); }}>
                    <td><StatusLabel status={u.status} /></td>
                    <td>
                      <a className="b" href={`?u=${u.id}`} onClick={(e) => { e.preventDefault(); open(u.id); }}>{u.username}</a>
                    </td>
                    <td>{u.display_name}</td>
                    <td className="d">{u.email ?? ''}</td>
                    {p.rolesRead && (u.external === true ? (
                      <td className="f">{t('idn.external')}</td>
                    ) : (
                      <td className={bindings && rolesOfUser(u.id, bindings, groupList, byGroup).length > 0 ? 'hi' : 'f'}>
                        {bindings ? rolesOfUser(u.id, bindings, groupList, byGroup, customs).map((h) => refName(t, h.ref, p.system)).join(', ') || '—' : '·'}
                      </td>
                    ))}
                    {p.groupsRead && <td className="tag">{groupsOf(u.id, groupList, byGroup).map((g) => g.name).join(', ')}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selected && <UserPanel user={selected} groups={groupList} byGroup={byGroup} {...(bindings ? { bindings } : {})} />}
        </div>
      )}
    </>
  );
}

function NewGroup({ org, onDone }: { org: string; onDone: (id?: string) => void }) {
  const t = useT();
  const create = useCreateGroup(org);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  return (
    <form
      className="pn"
      aria-label={t('idn.newGroup')}
      onSubmit={(e) => {
        e.preventDefault();
        create.mutate({ name: name.trim(), ...(description.trim() ? { description: description.trim() } : {}) }, { onSuccess: (g) => { onDone(g.id); } });
      }}
    >
      <div className="sec"><b>{t('idn.newGroup')}</b></div>
      <div className="form">
        <label htmlFor="ng-name" className="d">{t('idn.groupName')}</label>
        <input id="ng-name" className="box" required autoFocus maxLength={128} value={name} onChange={(e) => { setName(e.target.value); }} />
        <label htmlFor="ng-desc" className="d">{t('idn.description')}</label>
        <input id="ng-desc" className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
        {create.isError && <div className="full"><ErrorLine error={create.error} /></div>}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={create.isPending}>{t('common.create')} ↵</button>
          <button className="btn" type="button" onClick={() => { onDone(); }}>{t('common.cancel')}</button>
        </div>
      </div>
    </form>
  );
}

function GroupPanel({ group, members, users, bindings }: { group: Group; members: GroupMembership[]; users: User[]; bindings?: RoleBinding[] }) {
  const t = useT();
  const p = usePerms();
  const update = useUpdateGroup(p.org);
  const customs = useCustomRoles(p.org, p.rolesRead).data?.items ?? [];
  const toggle = useGroupMember(p.org);
  const [, setParams] = useSearchParams();
  const [name, setName] = useState(group.name);
  const [description, setDescription] = useState(group.description);
  const byId = new Map(users.map((u) => [u.id, u]));
  const memberIds = new Set(members.map((m) => m.user_id));
  const candidates = users.filter((u) => !memberIds.has(u.id) && u.status === 'active').sort((a, b) => a.username.localeCompare(b.username));
  const listed = [...members].sort((a, b) => (byId.get(a.user_id)?.username ?? '').localeCompare(byId.get(b.user_id)?.username ?? ''));
  const changed = name.trim() !== group.name || description.trim() !== group.description;
  return (
    <Panel label={group.name} title={group.name} state={<StatusLabel status={group.status} />} onClose={() => { setParams({}, { replace: true }); }}>
      {p.groupsWrite ? (
        <Part>
          <form
            className="form"
            aria-label={t('idn.editGroup')}
            onSubmit={(e) => {
              e.preventDefault();
              update.mutate({ id: group.id, body: { name: name.trim(), description: description.trim() } });
            }}
          >
            <label htmlFor="eg-name" className="d">{t('idn.groupName')}</label>
            <input id="eg-name" className="box" required maxLength={128} value={name} onChange={(e) => { setName(e.target.value); }} />
            <label htmlFor="eg-desc" className="d">{t('idn.description')}</label>
            <input id="eg-desc" className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
            {update.isError && <div className="full"><ErrorLine error={update.error} /></div>}
            <div className="full actions">
              <button className="btn pri" type="submit" disabled={!changed || update.isPending}>{t('common.save')}</button>
            </div>
          </form>
        </Part>
      ) : (
        group.description && <Part><p className="d">{group.description}</p></Part>
      )}
      <Part title={t('idn.members')} count={members.length}>
        {p.groupsWrite && (
          <Combo
            id={`add-${group.id}`}
            label={t('idn.addMember')}
            placeholder={t('idn.pickUser')}
            options={candidates.map((u) => ({ id: u.id, label: u.display_name && u.display_name !== u.username ? `${u.username} · ${u.display_name}` : u.username }))}
            disabled={toggle.isPending}
            onPick={(id) => { toggle.mutate({ group: group.id, user: id, on: true }); }}
          />
        )}
        {toggle.isError && <ErrorLine error={toggle.error} />}
        {listed.length === 0 ? (
          <p className="f">{t('idn.noMembers')}</p>
        ) : (
          <ul className="idn-members">
            {listed.map((m) => {
              const u = byId.get(m.user_id);
              return (
                <li key={`${m.user_id}-${m.source}`}>
                  <span className="b">{u?.username ?? m.user_id}</span>
                  <span className="d">{u?.display_name}</span>
                  {m.source === 'directory' && <span className="tag end">{t('idn.fromDirectory')}</span>}
                  {p.groupsWrite && m.source === 'manual' && (
                    <IconBtn id="x" className="end" label={t('idn.removeFromGroup')} disabled={toggle.isPending} onClick={() => { toggle.mutate({ group: group.id, user: m.user_id, on: false }); }} />
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Part>
      {p.rolesRead && bindings && (
        <Part title={t('role.roles')}>
          <GroupRoles org={p.org} system={p.system} group={group.id} bindings={rolesOfGroup(group.id, bindings)} customs={customs} canWrite={p.rolesWrite} />
        </Part>
      )}
      {p.groupsWrite && (
        <PanelFoot>
          <button
            className="btn"
            type="button"
            disabled={update.isPending}
            onClick={() => { update.mutate({ id: group.id, body: { status: group.status === 'active' ? 'disabled' : 'active' } }); }}
          >
            {group.status === 'active' ? t('idn.disable') : t('idn.enable')}
          </button>
          {group.status !== 'active' && <Info text={t('idn.disabledHint')} />}
        </PanelFoot>
      )}
    </Panel>
  );
}

export function GroupsPage() {
  const t = useT();
  const p = usePerms();
  const [params, setParams] = useSearchParams();
  const groups = useGroups(p.org, p.org !== '');
  const members = useMembers(p.org, p.org !== '');
  const groupList = groups.data?.items ?? [];
  const { byGroup } = useAllMemberships(p.org, groupList);
  const roles = useRoleBindings(p.org, p.rolesRead);
  const bindings = roles.data?.items;
  const customs = useCustomRoles(p.org, p.rolesRead).data?.items ?? [];
  const [q, setQ] = useState('');
  const filterRef = useRef<HTMLInputElement>(null);
  const creating = params.get('new') === '1' && p.groupsWrite;
  const selectedId = params.get('g') ?? '';
  const shown = groupList.filter((g) => matches(q, g.name, g.description)).sort((a, b) => a.name.localeCompare(b.name));
  const selected = groupList.find((g) => g.id === selectedId);
  const open = (id: string) => { setParams({ g: id }, { replace: true }); };

  useKeys({
    '/': () => filterRef.current?.focus(),
    ...(p.groupsWrite ? { n: () => { setParams({ new: '1' }, { replace: true }); } } : {}),
    Escape: () => { setParams({}, { replace: true }); },
  });

  return (
    <>
      <div className="head">
        <h1>{t('idn.groups')}</h1>
        <span className="d">{t('idn.groupsSub')}</span>
        {p.groupsWrite && (
          <span className="r actions">
            <button className="btn pri" type="button" onClick={() => { setParams({ new: '1' }, { replace: true }); }}>+ {t('idn.newGroup')}</button>
          </span>
        )}
      </div>
      {creating && <NewGroup org={p.org} onDone={(id) => { setParams(id ? { g: id } : {}, { replace: true }); }} />}
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input ref={filterRef} value={q} onChange={(e) => { setQ(e.target.value); }} placeholder={t('idn.filterGroups')} aria-label={t('idn.filterGroups')} maxLength={200} />
        <span className="d">{t('idn.count', { n: shown.length })}</span>
      </div>
      {groups.isError && <ErrorLine error={groups.error} />}
      {groups.isPending ? (
        <Loading />
      ) : (
        <div className={selected ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('idn.state')}</th>
                  <th>{t('idn.groupName')}</th>
                  <th>{t('idn.description')}</th>
                  {p.rolesRead && <th>{t('role.role')}</th>}
                  <th className="num">{t('idn.members')}</th>
                </tr>
              </thead>
              <tbody>
                {shown.length === 0 && (
                  <tr><td colSpan={5} className="empty">{q ? t('idn.noMatch') : t('idn.noGroupYet')}</td></tr>
                )}
                {shown.map((g) => (
                  <tr key={g.id} className={`row${g.id === selectedId ? ' sel' : ''}`} aria-selected={g.id === selectedId} onClick={() => { open(g.id); }}>
                    <td><StatusLabel status={g.status} /></td>
                    <td>
                      <a className="b" href={`?g=${g.id}`} onClick={(e) => { e.preventDefault(); open(g.id); }}>{g.name}</a>
                    </td>
                    <td className="d">{g.description}</td>
                    {p.rolesRead && (
                      <td className={bindings && rolesOfGroup(g.id, bindings).length > 0 ? 'hi' : 'f'}>
                        {bindings
                          ? roleRefs(customs)
                              .filter((r) => rolesOfGroup(g.id, bindings).some((b) => bindingKey(b) === r.key))
                              .map((r) => refName(t, r, p.system))
                              .join(', ') || '—'
                          : '·'}
                      </td>
                    )}
                    <td className="num">{new Set((byGroup.get(g.id) ?? []).map((m) => m.user_id)).size}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selected && <GroupPanel key={selected.id + selected.updated_at} group={selected} members={byGroup.get(selected.id) ?? []} users={members.data?.items ?? []} {...(bindings ? { bindings } : {})} />}
        </div>
      )}
    </>
  );
}
