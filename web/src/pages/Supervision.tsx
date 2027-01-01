// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useRef, useState, type SyntheticEvent } from 'react';
import { useSearchParams } from 'react-router';
import { GroupCombo } from '../components/GroupCombo';
import { MemberCombo } from '../components/MemberCombo';
import { Info } from '../components/Info';
import { Panel, Part } from '../components/Panel';
import { DeleteButton, ErrorLine, Loading } from '../components/ui';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import { useKeys } from '../lib/keys';
import {
  useAddSupervisionLink,
  useRemoveSupervisionLink,
  useSupervisionLinks,
  useSupervisionScope,
  type SupervisionLinkCreate,
  type SupervisionParty,
} from '../lib/supervision';
import { useSession } from '../lib/session';

/*
 * Supervision (ADR-0069): who oversees whom. A supervisor sees the
 * sessions, commands and recordings of the people attached to them, and of
 * the people attached to the supervisors they oversee. Everything is
 * searched and paged on the server: an organization may hold hundreds of
 * members, groups and links.
 */

type Kind = 'user' | 'group';
type TargetKind = Kind | 'organization';

/** The form that attaches a member, a group or the organization to a supervisor. */
function LinkForm({ org, onDone }: { org: string; onDone: () => void }) {
  const t = useT();
  const add = useAddSupervisionLink(org);
  const [supKind, setSupKind] = useState<Kind>('user');
  const [sup, setSup] = useState('');
  const [kind, setKind] = useState<TargetKind>('group');
  const [target, setTarget] = useState('');
  const ready = sup !== '' && (kind === 'organization' || target !== '') && !(supKind === kind && sup === target);
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!ready) return;
    const body: SupervisionLinkCreate = {
      ...(supKind === 'user' ? { supervisor_user_id: sup } : { supervisor_group_id: sup }),
      ...(kind === 'user' ? { user_id: target } : kind === 'group' ? { group_id: target } : { whole_org: true }),
    };
    add.mutate(body, {
      onSuccess: () => {
        // The supervisor stays: several targets are often attached in a row.
        setTarget('');
        onDone();
      },
    });
  };
  return (
    <form className="pn" aria-label={t('sup.attach')} onSubmit={submit} autoComplete="off">
      <div className="sec">
        <b>{t('sup.attach')}</b>
      </div>
      <div className="form">
        <span className="d">{t('sup.supervisor')}</span>
        <span className="sup-pick">
          <span className="tabs" role="group" aria-label={t('sup.supervisorKind')}>
            {(['user', 'group'] as const).map((k) => (
              <button
                key={k}
                type="button"
                className={`tab${supKind === k ? ' on' : ''}`}
                aria-pressed={supKind === k}
                onClick={() => {
                  setSupKind(k);
                  setSup('');
                }}
              >
                {t(`sup.kind.${k}`)}
              </button>
            ))}
          </span>
          {supKind === 'user' ? (
            <MemberCombo key="su" org={org} id="sup-supervisor" label={t('sup.supervisor')} value={sup} placeholder={t('sup.findUser')} onPick={setSup} />
          ) : (
            <GroupCombo key="sg" org={org} id="sup-supervisor" label={t('sup.supervisor')} value={sup} placeholder={t('sup.findGroup')} onPick={setSup} />
          )}
        </span>
        <span className="d">{t('sup.oversees')}</span>
        <span className="sup-pick">
          <span className="tabs" role="group" aria-label={t('sup.targetKind')}>
            {(['group', 'user', 'organization'] as const).map((k) => (
              <button
                key={k}
                type="button"
                className={`tab${kind === k ? ' on' : ''}`}
                aria-pressed={kind === k}
                onClick={() => {
                  setKind(k);
                  setTarget('');
                }}
              >
                {t(`sup.kind.${k}`)}
              </button>
            ))}
          </span>
          {kind === 'user' && (
            <MemberCombo key="tu" org={org} id="sup-target" label={t('sup.oversees')} value={target} placeholder={t('sup.findUser')} onPick={setTarget} />
          )}
          {kind === 'group' && (
            <GroupCombo key="tg" org={org} id="sup-target" label={t('sup.oversees')} value={target} placeholder={t('sup.findGroup')} onPick={setTarget} />
          )}
          {kind === 'organization' && <span className="f">{t('sup.wholeOrgHint')}</span>}
        </span>
        <p className="full f">{t('sup.chainHint')}</p>
        {add.isError && (
          <div className="full">
            <ErrorLine error={add.error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={!ready || add.isPending}>
            {t('sup.attachDo')} ↵
          </button>
        </div>
      </div>
    </form>
  );
}

/** Everyone a member sees, searched and paged on the server. */
function ScopePanel({ org, user, name, onClose }: { org: string; user: string; name: string; onClose: () => void }) {
  const t = useT();
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const scope = useSupervisionScope(org, user, q);
  const first = scope.data?.pages[0];
  const items = scope.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <Panel label={t('sup.scopeOf', { name })} title={t('sup.scopeOf', { name })} phrase onClose={onClose}>
      <Part>
        {scope.isError && <ErrorLine error={scope.error} />}
        {scope.isPending ? (
          <Loading />
        ) : (
          <>
            <p className="with-info">
              <span className={first?.all ? 'hi' : undefined}>{first?.all ? t('sup.scopeAll', { n: first.total }) : t('sup.scopeCount', { n: (first?.total ?? 1) - 1 })}</span>
              <Info text={t('sup.scopeNote')} />
            </p>
            <div className="filter">
              <span aria-hidden="true">/</span>
              <input
                value={text}
                onChange={(e) => {
                  setText(e.target.value);
                }}
                placeholder={t('sup.scopeFilter')}
                aria-label={t('sup.scopeFilter')}
                maxLength={200}
              />
            </div>
            <ul className="sup-scope">
              {items.length === 0 && <li className="f">{t('sup.scopeNone')}</li>}
              {items.map((u) => (
                <li key={u.id}>
                  <b>{u.username}</b>
                  {u.display_name && u.display_name !== u.username && <span className="f"> {u.display_name}</span>}
                  {u.id === user && <span className="f"> · {t('sup.self')}</span>}
                  {u.status !== 'active' && <span className="f"> · {t('sup.disabled')}</span>}
                </li>
              ))}
            </ul>
            {scope.hasNextPage && (
              <p>
                <button type="button" className="btn" disabled={scope.isFetchingNextPage} onClick={() => void scope.fetchNextPage()}>
                  {t('sup.more')}
                </button>
              </p>
            )}
          </>
        )}
      </Part>
    </Panel>
  );
}

function Party({ party, onOpen }: { party: SupervisionParty; onOpen: (id: string, name: string) => void }) {
  const t = useT();
  if (party.kind === 'organization') return <b className="hi">{t('sup.wholeOrg')}</b>;
  const name = party.name ?? '';
  return (
    <>
      <span className="tag">{t(`sup.tag.${party.kind}`)}</span>{' '}
      {party.kind === 'user' && party.id ? (
        <a
          className="b"
          href={`?u=${party.id}`}
          title={t('sup.seeScope', { name })}
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            onOpen(party.id ?? '', name);
          }}
        >
          {name}
        </a>
      ) : (
        <b>{name}</b>
      )}
    </>
  );
}

export function SupervisionPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { org, permissions } = useSession();
  const id = org?.id ?? '';
  const read = permissions.has('roles:read') || permissions.has('installation:organizations:read');
  const write = permissions.has('roles:write') || permissions.has('installation:organizations:write');
  const [params, setParams] = useSearchParams();
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const links = useSupervisionLinks(id, q, read);
  const remove = useRemoveSupervisionLink(id);
  const [adding, setAdding] = useState(false);
  const filterRef = useRef<HTMLInputElement>(null);
  const items = links.data?.pages.flatMap((p) => p.items) ?? [];
  const selected = params.get('u');
  const open = (user?: string, name?: string) => {
    setParams(user ? { u: user, n: name ?? '' } : {}, { replace: true });
  };

  useKeys({
    '/': () => filterRef.current?.focus(),
    ...(write
      ? {
          n: () => {
            setAdding(true);
          },
        }
      : {}),
    Escape: () => {
      if (selected) open();
      else setAdding(false);
    },
  });

  return (
    <>
      <div className="head">
        <h1>{t('sup.title')}</h1>
        <span className="d">{t('sup.sub')}</span>
        {write && !adding && (
          <span className="r actions">
            <button
              className="btn pri"
              type="button"
              onClick={() => {
                setAdding(true);
              }}
            >
              + {t('sup.attach')}
            </button>
          </span>
        )}
      </div>
      {write && adding && (
        <LinkForm
          org={id}
          onDone={() => {
            setText('');
          }}
        />
      )}
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input
          ref={filterRef}
          value={text}
          onChange={(e) => {
            setText(e.target.value);
          }}
          placeholder={t('sup.filter')}
          aria-label={t('sup.filter')}
          maxLength={200}
        />
      </div>
      {links.isError && <ErrorLine error={links.error} />}
      {remove.isError && <ErrorLine error={remove.error} />}
      {links.isPending ? (
        <Loading />
      ) : (
        <div className={selected ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('sup.supervisor')}</th>
                  <th>{t('sup.oversees')}</th>
                  <th>{t('sup.since')}</th>
                  {write && <th aria-label={t('sup.detach')} />}
                </tr>
              </thead>
              <tbody>
                {items.length === 0 && (
                  <tr>
                    <td colSpan={write ? 4 : 3} className="empty">
                      {q ? t('sup.noMatch') : t('sup.none')}
                    </td>
                  </tr>
                )}
                {items.map((l) => (
                  <tr key={l.id} className={`row${selected && (l.supervisor.id === selected || l.target.id === selected) ? ' sel' : ''}`}>
                    <td>
                      <Party party={l.supervisor} onOpen={open} />
                    </td>
                    <td>
                      <Party party={l.target} onOpen={open} />
                    </td>
                    <td className="f">{fmt.date(l.created_at)}</td>
                    {write && (
                      <td className="num">
                        <DeleteButton
                          label={t('sup.detach')}
                          confirm={t('sup.detachConfirm')}
                          busy={remove.isPending}
                          onDelete={() => {
                            remove.mutate(l.id);
                          }}
                        />
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
            {links.hasNextPage && (
              <p className="pad">
                <button type="button" className="btn" disabled={links.isFetchingNextPage} onClick={() => void links.fetchNextPage()}>
                  {t('sup.more')}
                </button>
              </p>
            )}
          </div>
          {selected && (
            <ScopePanel
              key={selected}
              org={id}
              user={selected}
              name={params.get('n') ?? ''}
              onClose={() => {
                open();
              }}
            />
          )}
        </div>
      )}
    </>
  );
}
