// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { CopyButton, DeleteButton, ErrorLine, Loading } from '../components/ui';
import {
  useConnector,
  useConnectors,
  useCreateConnector,
  useDeleteConnector,
  useNewConnectorToken,
  useUpdateConnector,
  type Connector,
} from '../lib/connectors';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import { useSession } from '../lib/session';

/*
 * Site connectors (ADR-0042). A connector is installed at a customer's
 * site and dials out to the central SSH gateway; the zones reached through
 * it are chosen on the Zones page. Its token is shown once, here, when the
 * connector is created or the token replaced.
 */

function usePerms() {
  const { org, permissions } = useSession();
  return { org: org?.id ?? '', write: permissions.has('assets:write') || permissions.has('installation:organizations:write') };
}

function State({ connector }: { connector: Connector }) {
  const t = useT();
  if (connector.status !== 'active') return <span className="f">{t('connectors.disabled')}</span>;
  return connector.connected ? <span className="go">● {t('connectors.connected')}</span> : <span className="bad">○ {t('connectors.disconnected')}</span>;
}

/** The token, once: it leaves the page when the panel is closed. */
function TokenPanel({ token, replaced, onDone }: { token: string; replaced: boolean; onDone: () => void }) {
  const t = useT();
  return (
    <section className="pn" aria-label={t('connectors.token')}>
      <div className="sec"><b>{t('connectors.token')}</b></div>
      <div className="pad">
        <p className="hi">{t('connectors.tokenOnce')}</p>
        <p className="actions">
          <code className="box" data-testid="connector-token">{token}</code>
          <CopyButton text={token} label={t('connectors.token')} />
        </p>
        <p className="f">{replaced ? t('connectors.tokenReplaced') : t('connectors.install')}</p>
        <p className="actions">
          <button type="button" className="btn pri" onClick={onDone}>{t('connectors.tokenDone')}</button>
        </p>
      </div>
    </section>
  );
}

function ConnectorForm({ org, connector, onDone, onToken }: { org: string; connector?: Connector; onDone: (id?: string) => void; onToken: (token: string) => void }) {
  const t = useT();
  const create = useCreateConnector(org);
  const update = useUpdateConnector(org);
  const [name, setName] = useState(connector?.name ?? '');
  const [description, setDescription] = useState(connector?.description ?? '');
  const busy = create.isPending || update.isPending;
  const error = create.error ?? update.error;
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!connector) {
      create.mutate(
        { name: name.trim(), ...(description.trim() ? { description: description.trim() } : {}) },
        { onSuccess: (r) => { onToken(r.token); onDone(r.connector.id); } },
      );
      return;
    }
    const body = {
      ...(name.trim() !== connector.name ? { name: name.trim() } : {}),
      ...(description.trim() !== connector.description ? { description: description.trim() } : {}),
    };
    if (Object.keys(body).length === 0) {
      onDone(connector.id);
      return;
    }
    update.mutate({ id: connector.id, body }, { onSuccess: () => { onDone(connector.id); } });
  };
  const idp = connector ? 'ec' : 'nc';
  const title = connector ? t('connectors.edit') : t('connectors.new');
  return (
    <form className="pn" aria-label={title} onSubmit={submit} autoComplete="off">
      <div className="sec"><b>{title}</b></div>
      <div className="form">
        <label htmlFor={`${idp}-name`} className="d">{t('connectors.name')}</label>
        <input id={`${idp}-name`} className="box" required maxLength={200} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
        <label htmlFor={`${idp}-desc`} className="d">{t('assets.description')}</label>
        <input id={`${idp}-desc`} className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
        {error && (
          <div className="full">
            <ErrorLine error={error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={busy || !name.trim()}>{connector ? t('common.save') : t('common.create')} ↵</button>
          <button className="btn" type="button" onClick={() => { onDone(connector?.id); }}>{t('common.cancel')}</button>
        </div>
      </div>
    </form>
  );
}

function ConnectorPanel({ org, connector, write, onClose, onToken }: { org: string; connector: Connector; write: boolean; onClose: () => void; onToken: (token: string) => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const [editing, setEditing] = useState(false);
  const update = useUpdateConnector(org);
  const token = useNewConnectorToken(org);
  const del = useDeleteConnector(org);
  if (editing) return <ConnectorForm org={org} connector={connector} onDone={() => { setEditing(false); }} onToken={onToken} />;
  const error = update.error ?? token.error ?? del.error;
  const active = connector.status === 'active';
  return (
    <section className="pn" aria-label={connector.name}>
      <div className="sec">
        <b>{connector.name}</b>
        <span className="r actions">
          {write && <button type="button" className="btn" onClick={() => { setEditing(true); }}>{t('common.edit')}</button>}
          <button type="button" className="btn" onClick={onClose}>{t('common.close')}</button>
        </span>
      </div>
      {error && <ErrorLine error={error} />}
      <div className="kv">
        <span>{t('connectors.state')}</span>
        <span><State connector={connector} /></span>
        <span>{t('connectors.seen')}</span>
        <span>{connector.seen_at ? fmt.dateTime(connector.seen_at) : <span className="f">{t('connectors.never')}</span>}</span>
        <span>{t('connectors.address')}</span>
        <span>{connector.seen_address ?? <span className="f">—</span>}</span>
        <span>{t('connectors.replica')}</span>
        <span>{connector.seen_instance ?? <span className="f">—</span>}</span>
        <span>{t('connectors.hostKey')}</span>
        <span>{connector.host_key_fingerprint ?? <span className="f">{t('connectors.noHostKey')}</span>}</span>
        <span>{t('connectors.zones')}</span>
        <span>
          <Link to="/admin/zones">{t('connectors.zonesCount', { n: connector.zones })}</Link>
        </span>
        <span>{t('assets.description')}</span>
        <span>{connector.description || <span className="f">—</span>}</span>
        <span>{t('assets.updated')}</span>
        <span>{fmt.dateTime(connector.updated_at)}</span>
      </div>
      {write && (
        <div className="pad">
          <p className="actions">
            <button
              type="button"
              className="btn"
              disabled={update.isPending}
              onClick={() => { update.mutate({ id: connector.id, body: { status: active ? 'disabled' : 'active' } }); }}
            >
              {active ? t('connectors.disable') : t('connectors.enable')}
            </button>
            <DeleteButton
              label={t('connectors.newToken')}
              confirm={t('connectors.newTokenConfirm')}
              busy={token.isPending}
              onDelete={() => { token.mutate(connector.id, { onSuccess: (r) => { onToken(r.token); } }); }}
            />
            {connector.host_key_fingerprint && (
              <DeleteButton
                label={t('connectors.forgetKey')}
                confirm={t('connectors.forgetKeyConfirm')}
                busy={update.isPending}
                onDelete={() => { update.mutate({ id: connector.id, body: { forget_host_key: true } }); }}
              />
            )}
            <DeleteButton label={t('common.delete')} confirm={t('connectors.deleteConfirm')} busy={del.isPending} onDelete={() => { del.mutate(connector.id, { onSuccess: onClose }); }} />
          </p>
          {connector.host_key_fingerprint && <p className="f">{t('connectors.forgetKeyHint')}</p>}
        </div>
      )}
    </section>
  );
}

export function ConnectorsPage() {
  const t = useT();
  const p = usePerms();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);
  // The token just made, and whether it replaced another: kept in memory
  // only, until the administrator says it is copied.
  const [token, setToken] = useState<{ value: string; replaced: boolean } | null>(null);
  const needle = useDebounced(q.trim(), 250);
  const connectors = useConnectors(p.org, needle, cursors[cursors.length - 1]);
  const items = connectors.data?.items ?? [];
  const next = connectors.data?.next_cursor;
  const creating = params.get('new') === '1' && p.write;
  const selectedId = params.get('c') ?? '';
  const one = useConnector(p.org, selectedId);
  const selected = one.data;
  const open = (id?: string) => { setParams(id ? { c: id } : {}, { replace: true }); };
  return (
    <>
      <div className="head">
        <h1>{t('connectors.title')}</h1>
        <span className="d">{t('connectors.subtitle')}</span>
        {p.write && (
          <span className="r actions">
            <button className="btn pri" type="button" onClick={() => { setParams({ new: '1' }, { replace: true }); }}>+ {t('connectors.new')}</button>
          </span>
        )}
      </div>
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input value={q} onChange={(e) => { setQ(e.target.value); setCursors([]); }} placeholder={t('connectors.filter')} aria-label={t('connectors.filter')} maxLength={200} />
      </div>
      {token && <TokenPanel token={token.value} replaced={token.replaced} onDone={() => { setToken(null); }} />}
      {creating && <ConnectorForm org={p.org} onDone={open} onToken={(value) => { setToken({ value, replaced: false }); }} />}
      {connectors.isError && <ErrorLine error={connectors.error} />}
      {connectors.isPending ? (
        <Loading />
      ) : (
        <div className={selected ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('connectors.name')}</th>
                  <th>{t('connectors.state')}</th>
                  <th>{t('connectors.address')}</th>
                  <th className="num">{t('connectors.zones')}</th>
                </tr>
              </thead>
              <tbody>
                {items.length === 0 && (
                  <tr><td colSpan={4} className="empty">{t('connectors.none')}</td></tr>
                )}
                {items.map((c) => (
                  <tr key={c.id} className={`row${c.id === selected?.id ? ' sel' : ''}`} aria-selected={c.id === selected?.id} onClick={() => { open(c.id); }}>
                    <td>
                      <a className="b" href={`?c=${c.id}`} onClick={(e) => { e.preventDefault(); open(c.id); }}>{c.name}</a>
                    </td>
                    <td><State connector={c} /></td>
                    <td>{c.seen_address ?? <span className="f">—</span>}</td>
                    <td className="num">{c.zones}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="actions pad-top pad">
              <button type="button" className="btn" disabled={cursors.length === 0} onClick={() => { setCursors((c) => c.slice(0, -1)); }}>‹</button>
              <button type="button" className="btn" disabled={!next} onClick={() => { if (next) setCursors((c) => [...c, next]); }}>›</button>
            </div>
          </div>
          {selected && (
            <ConnectorPanel
              key={selected.id}
              org={p.org}
              connector={selected}
              write={p.write}
              onClose={() => { open(); }}
              onToken={(value) => { setToken({ value, replaced: true }); }}
            />
          )}
        </div>
      )}
    </>
  );
}
