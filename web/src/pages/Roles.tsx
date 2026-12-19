// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useRef, useState, type ReactNode, type SyntheticEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { DeleteButton, ErrorLine, Loading } from '../components/ui';
import { useKeys } from '../lib/keys';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useGroups, useMembers } from '../lib/policies';
import { IMPLIED, RIGHTS, permsOfLine, unplaced, type RightsLine } from '../lib/rights';
import { ROLES, roleHint, roleLabel, useCreateCustomRole, useCustomRoles, useDeleteCustomRole, useRoleBindings, useUpdateCustomRole, type CustomRole, type Role } from '../lib/roles';
import { useSession } from '../lib/session';

/*
 * Roles (ADR-0044, ADR-0045): the built-in roles with what each allows, and
 * the roles an organization defines by ticking rights. Giving a role stays
 * on the panel of a user or a group.
 */

function usePermName() {
  const t = useT();
  return (p: string) => {
    const k = `perm.${p}` as Key;
    const s = t(k);
    return s === k ? p : s;
  };
}

/** The short name of an action in the grid, its full sentence in the tooltip. */
function useShortName() {
  const t = useT();
  const name = usePermName();
  return (p: string) => {
    const k = `perm.short.${p}` as Key;
    const s = t(k);
    return s === k ? name(p) : s;
  };
}

/** The rights of a role, read only, as the grid: what it sees, changes and does. */
function Rights({ perms }: { perms: readonly string[] }) {
  const t = useT();
  const name = usePermName();
  const short = useShortName();
  const held = new Set(perms);
  const lines = RIGHTS.flatMap((b) => b.lines).filter((l) => permsOfLine(l).some((p) => held.has(p)));
  const other = unplaced(perms);
  return (
    <table className="rights-grid" aria-label={t('roles.rights')}>
      <thead>
        <tr>
          <th />
          <th>{t('roles.col.read')}</th>
          <th>{t('roles.col.write')}</th>
          <th>{t('roles.col.more')}</th>
        </tr>
      </thead>
      <tbody>
        {lines.map((l) => (
          <tr key={l.title}>
            <td>{t(l.title)}</td>
            <Mark p={l.read} held={held} title={l.read && name(l.read)} />
            <Mark p={l.write} held={held} title={l.write && name(l.write)} />
            <td className="f">
              {(l.more ?? [])
                .filter((p) => held.has(p))
                .map((p) => (
                  <span key={p} className="hi" title={name(p)}>
                    {short(p)}
                  </span>
                ))
                .reduce<ReactNode[]>((acc, x, i) => (i === 0 ? [x] : [...acc, ', ', x]), [])}
            </td>
          </tr>
        ))}
        {other.length > 0 && (
          <tr>
            <td>{t('roles.g.other')}</td>
            <td colSpan={3}>{other.map(name).join(' · ')}</td>
          </tr>
        )}
      </tbody>
    </table>
  );
}

function Mark({ p, held, title }: { p?: string | undefined; held: Set<string>; title?: string | undefined }) {
  if (!p) return <td className="f" />;
  return (
    <td className={held.has(p) ? 'hi' : 'f'} title={title}>
      {held.has(p) ? '●' : '·'}
    </td>
  );
}

/** Who holds a role here: members and groups, each a link to their panel. */
function Holders({ org, row }: { org: string; row: Row }) {
  const t = useT();
  const bindings = useRoleBindings(org, true);
  const members = useMembers(org);
  const groups = useGroups(org);
  if (bindings.isPending) return <Loading />;
  const mine = (bindings.data?.items ?? []).filter((b) => (row.custom ? b.custom_role_id === row.custom.id : b.role === row.builtin && b.custom_role_id === undefined));
  const users = new Map((members.data?.items ?? []).map((u) => [u.id, u]));
  const gs = new Map((groups.data?.items ?? []).map((g) => [g.id, g]));
  return (
    <div className="holders">
      <div className="sec">
        <b>{t('roles.holders')}</b>
        <span className="d">{mine.length}</span>
      </div>
      {mine.length === 0 ? (
        <p className="f">{t('roles.noHolder')}</p>
      ) : (
        <ul className="idn-members">
          {mine.map((b) => {
            const u = b.user_id ? users.get(b.user_id) : undefined;
            const g = b.group_id ? gs.get(b.group_id) : undefined;
            return (
              <li key={b.id}>
                {b.user_id ? (
                  <Link className="b" to={`/admin/users?u=${b.user_id}`}>{u?.username ?? b.user_id}</Link>
                ) : (
                  <Link className="b tag" to={`/admin/groups?g=${b.group_id ?? ''}`}>@{g?.name ?? b.group_id}</Link>
                )}
                <span className="d">{u ? u.display_name : t('roles.viaGroup')}</span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/** Every role side by side: one column per role, one line per part of the console. */
function Compare({ rows }: { rows: Row[] }) {
  const t = useT();
  const name = usePermName();
  const lines = RIGHTS.flatMap((b) => b.lines).filter((l) => rows.some((r) => permsOfLine(l).some((p) => r.perms.includes(p))));
  const cell = (l: RightsLine, r: Row) => {
    const held = new Set(r.perms);
    const level = l.write && held.has(l.write) ? '●' : l.read && held.has(l.read) ? '○' : '';
    const more = (l.more ?? []).filter((p) => held.has(p));
    const text = `${level}${more.length > 0 ? `+${String(more.length)}` : ''}`;
    const tip = [l.write && held.has(l.write) ? l.write : l.read && held.has(l.read) ? l.read : undefined, ...more].filter((p): p is string => p !== undefined).map(name).join('\n');
    return { text, tip };
  };
  return (
    <div className="wrap pad-top">
      <p className="f">{t('roles.legend')}</p>
      <table className="rights-grid compare" aria-label={t('roles.compare')}>
        <thead>
          <tr>
            <th />
            {rows.map((r) => (
              <th key={r.key} title={r.hint}>
                {r.name}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {lines.map((l) => (
            <tr key={l.title}>
              <td>{t(l.title)}</td>
              {rows.map((r) => {
                const c = cell(l, r);
                return (
                  <td key={r.key} className={c.text ? 'hi' : 'f'} title={c.tip || undefined}>
                    {c.text || '·'}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Tick({ p, on, label, onChange }: { p: string; on: boolean; label: string; onChange: (p: string, on: boolean) => void }) {
  return (
    <input
      type="checkbox"
      aria-label={label}
      title={`${label} (${p})`}
      checked={on}
      onChange={(e) => {
        onChange(p, e.target.checked);
      }}
    />
  );
}

function RoleForm({ org, assignable, role, from, onDone }: { org: string; assignable: string[]; role?: CustomRole; from?: { name: string; permissions: string[] }; onDone: (id?: string) => void }) {
  const t = useT();
  const name = usePermName();
  const short = useShortName();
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
        // Down the chain: export needs replay, which needs the sessions.
        for (let q: string | undefined = p; q; q = IMPLIED[q]) next.add(q);
      } else {
        // A read goes with what needs it, up the chain.
        const drop = (q: string) => {
          next.delete(q);
          for (const [w, r] of Object.entries(IMPLIED)) if (r === q && next.has(w)) drop(w);
        };
        drop(p);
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
          <table className="rights-grid pick">
            <thead>
              <tr>
                <th />
                <th>{t('roles.col.read')}</th>
                <th>{t('roles.col.write')}</th>
                <th>{t('roles.col.more')}</th>
              </tr>
            </thead>
            <tbody>
              {RIGHTS.flatMap((b) => b.lines)
                .filter((l) => permsOfLine(l).some((p) => assignable.includes(p)))
                .map((l) => (
                  <tr key={l.title}>
                    <td>{t(l.title)}</td>
                    {[l.read, l.write].map((p, i) => (
                      <td key={i}>{p && assignable.includes(p) && <Tick p={p} on={picked.has(p)} label={name(p)} onChange={toggle} />}</td>
                    ))}
                    <td>
                      {(l.more ?? [])
                        .filter((p) => assignable.includes(p))
                        .map((p) => (
                          <label key={p} className="tick-more" title={name(p)}>
                            <Tick p={p} on={picked.has(p)} label={name(p)} onChange={toggle} />
                            {short(p)}
                          </label>
                        ))}
                    </td>
                  </tr>
                ))}
              {unplaced(assignable).map((p) => (
                <tr key={p}>
                  <td>{name(p)}</td>
                  <td colSpan={3}>
                    <Tick p={p} on={picked.has(p)} label={name(p)} onChange={toggle} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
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
  const comparing = params.get('v') === 'compare';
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
        <span className="r actions">
          <button
            className="btn"
            type="button"
            aria-pressed={comparing}
            onClick={() => {
              setParams(comparing ? {} : { v: 'compare' }, { replace: true });
            }}
          >
            {t(comparing ? 'roles.list' : 'roles.compare')}
          </button>
          {write && (
            <button
              className="btn pri"
              type="button"
              onClick={() => {
                setParams({ m: 'new' }, { replace: true });
              }}
            >
              + {t('roles.new')}
            </button>
          )}
        </span>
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
      {comparing && !creating && list.data ? (
        <Compare rows={shown} />
      ) : list.isPending ? (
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
                <Holders org={id} row={selected} />
              </section>
            ))}
        </div>
      )}
    </>
  );
}
