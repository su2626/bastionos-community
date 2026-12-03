// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useRef, useState, type SyntheticEvent } from 'react';
import { useSearchParams } from 'react-router';
import { DeleteButton, ErrorLine, Loading } from '../components/ui';
import { useKeys } from '../lib/keys';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { ROLES, roleHint, roleLabel, useCreateCustomRole, useCustomRoles, useDeleteCustomRole, useUpdateCustomRole, type CustomRole, type Role } from '../lib/roles';
import { useSession } from '../lib/session';

/*
 * Roles (ADR-0044, ADR-0045): the built-in roles with what each allows, and
 * the roles an organization defines by ticking rights. Giving a role stays
 * on the panel of a user or a group.
 */

/** The rights, by part of the console, in the order the server lists them. */
const GROUPS: { title: Key; prefixes: string[] }[] = [
  {
    title: 'roles.g.inventory',
    prefixes: ['assets:', 'accounts:', 'secrets:'],
  },
  {
    title: 'roles.g.identities',
    prefixes: ['members:', 'groups:', 'roles:', 'directories:', 'identity_providers:'],
  },
  { title: 'roles.g.access', prefixes: ['policies:'] },
  { title: 'roles.g.sessions', prefixes: ['sessions:', 'recordings:'] },
  { title: 'roles.g.audit', prefixes: ['audit:'] },
  { title: 'roles.g.org', prefixes: ['organization:'] },
];

/** A right that is useless without a read: ticking it ticks the read, as the server does. */
const IMPLIED: Record<string, string> = {
  'members:write': 'members:read',
  'groups:write': 'groups:read',
  'assets:write': 'assets:read',
  'accounts:write': 'accounts:read',
  'secrets:write': 'accounts:read',
  'policies:write': 'policies:read',
  'sessions:terminate': 'sessions:read',
  'sessions:monitor': 'sessions:read',
  'recordings:read': 'sessions:read',
};

function grouped(perms: readonly string[]) {
  const out = GROUPS.map((g) => ({
    title: g.title,
    perms: perms.filter((p) => g.prefixes.some((x) => p.startsWith(x))),
  }));
  const rest = perms.filter((p) => !GROUPS.some((g) => g.prefixes.some((x) => p.startsWith(x))));
  return [...out, { title: 'roles.g.other' as Key, perms: rest }].filter((g) => g.perms.length > 0);
}

function usePermName() {
  const t = useT();
  return (p: string) => {
    const k = `perm.${p}` as Key;
    const s = t(k);
    return s === k ? p : s;
  };
}

/** The rights of a role, read only, by part of the console. */
function Rights({ perms }: { perms: readonly string[] }) {
  const t = useT();
  const name = usePermName();
  return (
    <div className="kv">
      {grouped(perms).map((g) => (
        <RightsLine key={g.title} title={t(g.title)} items={g.perms.map(name)} />
      ))}
    </div>
  );
}

function RightsLine({ title, items }: { title: string; items: string[] }) {
  return (
    <>
      <span>{title}</span>
      <span>{items.join(' · ')}</span>
    </>
  );
}

function RoleForm({ org, assignable, role, from, onDone }: { org: string; assignable: string[]; role?: CustomRole; from?: { name: string; permissions: string[] }; onDone: (id?: string) => void }) {
  const t = useT();
  const name = usePermName();
  const create = useCreateCustomRole(org);
  const update = useUpdateCustomRole(org);
  const start = role?.permissions ?? from?.permissions ?? [];
  const [title, setTitle] = useState(role?.name ?? (from ? t('roles.copyOf', { name: from.name }) : ''));
  const [description, setDescription] = useState(role?.description ?? '');
  const [picked, setPicked] = useState<Set<string>>(() => new Set(start.filter((p) => assignable.includes(p))));
  const dropped = start.filter((p) => !assignable.includes(p) && p !== 'organization:read').length;
  const busy = create.isPending || update.isPending;
  const error = create.error ?? update.error;
  const toggle = (p: string, on: boolean) => {
    setPicked((s) => {
      const next = new Set(s);
      if (on) {
        next.add(p);
        const read = IMPLIED[p];
        if (read) next.add(read);
      } else {
        next.delete(p);
        // A read goes with what needs it.
        for (const [w, r] of Object.entries(IMPLIED)) if (r === p) next.delete(w);
      }
      return next;
    });
  };
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (picked.size === 0) return;
    const permissions = assignable.filter((p) => picked.has(p));
    if (!role) {
      create.mutate(
        {
          name: title.trim(),
          permissions,
          ...(description.trim() ? { description: description.trim() } : {}),
        },
        {
          onSuccess: (r) => {
            onDone(r.id);
          },
        },
      );
      return;
    }
    update.mutate(
      {
        id: role.id,
        body: {
          name: title.trim(),
          description: description.trim(),
          permissions,
        },
      },
      {
        onSuccess: () => {
          onDone(role.id);
        },
      },
    );
  };
  const idp = role ? 'er' : 'nr';
  return (
    <form className="pn" aria-label={role ? t('roles.edit') : t('roles.new')} onSubmit={submit} autoComplete="off">
      <div className="sec">
        <b>{role ? t('roles.edit') : t('roles.new')}</b>
      </div>
      <div className="form">
        <label htmlFor={`${idp}-name`} className="d">
          {t('roles.name')}
        </label>
        <input
          id={`${idp}-name`}
          className="box"
          required
          maxLength={100}
          autoFocus
          value={title}
          onChange={(e) => {
            setTitle(e.target.value);
          }}
        />
        <label htmlFor={`${idp}-desc`} className="d">
          {t('assets.description')}
        </label>
        <input
          id={`${idp}-desc`}
          className="box"
          maxLength={1000}
          value={description}
          onChange={(e) => {
            setDescription(e.target.value);
          }}
        />
        <span className="d">{t('roles.rights')}</span>
        <div>
          <p className="f">{t('roles.pick')}</p>
          {grouped(assignable).map((g) => (
            <fieldset key={g.title} className="roles rights">
              <legend className="d">{t(g.title)}</legend>
              {g.perms.map((p) => (
                <label key={p} className="role-row">
                  <input
                    type="checkbox"
                    checked={picked.has(p)}
                    onChange={(e) => {
                      toggle(p, e.target.checked);
                    }}
                  />
                  <b>{name(p)}</b>
                  <span className="f">{p}</span>
                </label>
              ))}
            </fieldset>
          ))}
          <p className="f">{t('roles.reserved')}</p>
          {dropped > 0 && <p className="hi">{t('roles.notAssignable', { n: dropped })}</p>}
          {role && role.bindings > 0 && <p className="hi">{t('roles.appliesNow')}</p>}
          {picked.size === 0 && (
            <p className="f" role="status">
              {t('roles.pickOne')}
            </p>
          )}
        </div>
        {error && (
          <div className="full">
            <ErrorLine error={error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={busy || picked.size === 0 || title.trim() === ''}>
            {role ? t('common.save') : t('common.create')} ↵
          </button>
          <button
            className="btn"
            type="button"
            onClick={() => {
              onDone(role?.id);
            }}
          >
            {t('common.cancel')}
          </button>
        </div>
      </div>
    </form>
  );
}

type Row = {
  key: string;
  name: string;
  hint: string;
  perms: string[];
  bindings: number;
  builtin?: Role;
  custom?: CustomRole;
};

export function RolesPage() {
  const t = useT();
  const { org, permissions } = useSession();
  const id = org?.id ?? '';
  const system = org?.is_system ?? false;
  const read = permissions.has('roles:read') || permissions.has('installation:organizations:read');
  const write = permissions.has('roles:write') || permissions.has('installation:organizations:write');
  const list = useCustomRoles(id, read);
  const del = useDeleteCustomRole(id);
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState('');
  const filterRef = useRef<HTMLInputElement>(null);
  const assignable = list.data?.assignable_permissions ?? [];
  const rows: Row[] = [
    ...ROLES.map((r) => ({
      key: r,
      name: t(roleLabel(r, system)),
      hint: t(roleHint(r, system)),
      perms: list.data?.built_in.find((b) => b.role === r)?.permissions ?? [],
      bindings: list.data?.built_in.find((b) => b.role === r)?.bindings ?? 0,
      builtin: r,
    })),
    ...(list.data?.items ?? []).map((c) => ({
      key: `custom:${c.id}`,
      name: c.name,
      hint: c.description,
      perms: c.permissions,
      bindings: c.bindings,
      custom: c,
    })),
  ];
  const needle = q.trim().toLowerCase();
  const shown = rows.filter((r) => needle === '' || r.name.toLowerCase().includes(needle) || r.hint.toLowerCase().includes(needle));
  const selected = rows.find((r) => r.key === params.get('r'));
  const mode = params.get('m');
  const creating = write && (mode === 'new' || mode === 'from');
  const editing = write && mode === 'edit' && selected?.custom;
  const open = (key?: string) => {
    setParams(key ? { r: key } : {}, { replace: true });
  };

  useKeys({
    '/': () => filterRef.current?.focus(),
    ...(write
      ? {
          n: () => {
            setParams({ m: 'new' }, { replace: true });
          },
        }
      : {}),
    Escape: () => {
      open();
    },
  });

  return (
    <>
      <div className="head">
        <h1>{t('roles.title')}</h1>
        <span className="d">{t('roles.sub')}</span>
        {write && (
          <span className="r actions">
            <button
              className="btn pri"
              type="button"
              onClick={() => {
                setParams({ m: 'new' }, { replace: true });
              }}
            >
              + {t('roles.new')}
            </button>
          </span>
        )}
      </div>
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input
          ref={filterRef}
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
          }}
          placeholder={t('roles.filter')}
          aria-label={t('roles.filter')}
          maxLength={100}
        />
      </div>
      {creating && (
        <RoleForm
          org={id}
          assignable={assignable}
          {...(mode === 'from' && selected ? { from: { name: selected.name, permissions: selected.perms } } : {})}
          onDone={(rid) => {
            open(rid ? `custom:${rid}` : selected?.key);
          }}
        />
      )}
      {list.isError && <ErrorLine error={list.error} />}
      {list.isPending ? (
        <Loading />
      ) : (
        <div className={selected && !creating ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('roles.name')}</th>
                  <th>{t('roles.kind')}</th>
                  <th className="num">{t('roles.rights')}</th>
                  <th className="num">{t('roles.held')}</th>
                </tr>
              </thead>
              <tbody>
                {shown.length === 0 && (
                  <tr>
                    <td colSpan={4} className="empty">
                      {t('roles.none')}
                    </td>
                  </tr>
                )}
                {shown.map((r) => (
                  <tr
                    key={r.key}
                    className={`row${r.key === selected?.key ? ' sel' : ''}`}
                    aria-selected={r.key === selected?.key}
                    onClick={() => {
                      open(r.key);
                    }}
                  >
                    <td>
                      <a
                        className="b"
                        href={`?r=${r.key}`}
                        onClick={(e) => {
                          e.preventDefault();
                          open(r.key);
                        }}
                      >
                        {r.name}
                      </a>
                      <span className="f"> {r.hint}</span>
                    </td>
                    <td className={r.custom ? 'hi' : 'f'}>{t(r.custom ? 'roles.custom' : 'roles.builtIn')}</td>
                    <td className="num">{r.perms.length}</td>
                    <td className="num">{r.bindings}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selected &&
            !creating &&
            (editing && selected.custom ? (
              <RoleForm
                key={selected.key}
                org={id}
                assignable={assignable}
                role={selected.custom}
                onDone={(rid) => {
                  open(rid ? `custom:${rid}` : selected.key);
                }}
              />
            ) : (
              <section className="pn" aria-label={selected.name}>
                <div className="sec">
                  <b>{selected.name}</b>
                  <span className="r actions">
                    {write && selected.custom && (
                      <>
                        <button
                          type="button"
                          className="btn"
                          onClick={() => {
                            setParams({ r: selected.key, m: 'edit' }, { replace: true });
                          }}
                        >
                          {t('common.edit')}
                        </button>
                        <DeleteButton
                          label={t('common.delete')}
                          confirm={t('roles.deleteConfirm')}
                          busy={del.isPending}
                          onDelete={() => {
                            del.mutate(selected.custom?.id ?? '', {
                              onSuccess: () => {
                                open();
                              },
                            });
                          }}
                        />
                      </>
                    )}
                    {write && (
                      <button
                        type="button"
                        className="btn"
                        onClick={() => {
                          setParams({ r: selected.key, m: 'from' }, { replace: true });
                        }}
                      >
                        {t('roles.startFrom')}
                      </button>
                    )}
                    <button
                      type="button"
                      className="btn"
                      onClick={() => {
                        open();
                      }}
                    >
                      {t('common.close')}
                    </button>
                  </span>
                </div>
                {del.isError && <ErrorLine error={del.error} />}
                {selected.custom && selected.custom.bindings > 0 && write && <p className="f">{t('roles.inUse')}</p>}
                {!selected.custom && <p className="f">{t('roles.builtInNote')}</p>}
                {selected.hint && <p>{selected.hint}</p>}
                <Rights perms={selected.perms} />
                <p className="f">{t('roles.heldCount', { n: selected.bindings })}</p>
              </section>
            ))}
        </div>
      )}
    </>
  );
}
