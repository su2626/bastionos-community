// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { useSearchParams } from 'react-router';
import { DeleteButton, ErrorLine, Loading } from '../components/ui';
import {
  authsOf,
  CATEGORIES,
  KINDS,
  useAuditDestinations,
  useCreateAuditDestination,
  useDeleteAuditDestination,
  useRemoveAuditClientCertificate,
  useSetAuditClientCertificate,
  useSetAuditSecret,
  useTestAuditDestination,
  useUpdateAuditDestination,
  validEndpoint,
  type AuditAuth,
  type AuditCategory,
  type AuditDestination,
  type AuditDestinationUpdate,
  type AuditKind,
} from '../lib/auditexport';
import { useDateFormat, useT } from '../lib/i18n';
import { useAllOrganizations } from '../lib/orgs';
import { useSession } from '../lib/session';

/** The client certificate a destination presents (mutual TLS): shown, replaced or removed; the key is never shown. */
function ClientCertificate({ d, write }: { d: AuditDestination; write: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const [cert, setCert] = useState('');
  const [key, setKey] = useState('');
  const set = useSetAuditClientCertificate();
  const remove = useRemoveAuditClientCertificate();
  const [now] = useState(() => Date.now());
  const c = d.client_certificate;
  // Flagged a month before it expires.
  const soon = c ? new Date(c.not_after).getTime() - now < 30 * 24 * 3600 * 1000 : false;
  return (
    <div className="pad" aria-label={t('aexp.clientCert')}>
      <p>
        <b>{t('aexp.clientCert')}</b>{' '}
        {c ? (
          <>
            <code>{c.subject}</code> · {t('aexp.clientCert.issuer', { issuer: c.issuer })} ·{' '}
            <span className={soon ? 'bad' : ''}>{t('aexp.clientCert.until', { at: fmt.dateTime(c.not_after) })}</span>
          </>
        ) : (
          t('aexp.clientCert.none')
        )}
      </p>
      {(set.error ?? remove.error) && <ErrorLine error={set.error ?? remove.error} />}
      {write && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (cert && key) set.mutate({ id: d.id, certificate: cert, key }, { onSuccess: () => { setCert(''); setKey(''); } });
          }}
        >
          <textarea
            className="box"
            rows={3}
            spellCheck={false}
            aria-label={t('aexp.clientCert.pem')}
            placeholder="-----BEGIN CERTIFICATE-----"
            maxLength={32768}
            value={cert}
            onChange={(e) => { setCert(e.target.value); }}
          />
          <textarea
            className="box"
            rows={3}
            spellCheck={false}
            autoComplete="off"
            aria-label={t('aexp.clientCert.key')}
            placeholder="-----BEGIN PRIVATE KEY-----"
            maxLength={16384}
            value={key}
            onChange={(e) => { setKey(e.target.value); }}
          />
          <p className="actions">
            <button type="submit" className="btn" disabled={!cert || !key || set.isPending}>
              {c ? t('aexp.clientCert.replace') : t('aexp.clientCert.set')}
            </button>
            {c && (
              <button type="button" className="btn" disabled={remove.isPending} onClick={() => { remove.mutate(d.id); }}>
                {t('aexp.clientCert.remove')}
              </button>
            )}
          </p>
        </form>
      )}
    </div>
  );
}

/*
 * Audit export (ADR-0050): where the installation's audit events go, and
 * how delivery goes. Only the installation's administrators choose; its
 * auditors read the health.
 */

function Health({ d }: { d: AuditDestination }) {
  const t = useT();
  if (d.status !== 'active') return <span className="f">{t('aexp.disabled')}</span>;
  if (d.failing_since) return <span className="bad">✕ {t('aexp.failing')}</span>;
  if (!d.last_delivery_at) return <span className="f">○ {t('aexp.waiting')}</span>;
  return <span className="go">● {t('aexp.ok')}</span>;
}

function placeholder(kind: AuditKind): string {
  switch (kind) {
    case 'loki':
      return 'https://loki.example.com';
    case 'syslog':
      return 'siem.example.com:6514';
    case 'jetstream':
      return 'tls://nats.example.com:4222';
    default:
      return 'https://search.example.com:9200';
  }
}

function DestinationForm({ dest, onDone }: { dest?: AuditDestination; onDone: (id?: string) => void }) {
  const t = useT();
  const create = useCreateAuditDestination();
  const update = useUpdateAuditDestination();
  const orgs = useAllOrganizations();
  const [name, setName] = useState(dest?.name ?? '');
  const [kind, setKind] = useState<AuditKind>(dest?.kind ?? 'loki');
  const [endpoint, setEndpoint] = useState(dest?.endpoint ?? '');
  const [auth, setAuth] = useState<AuditAuth>(dest?.auth ?? 'none');
  const [username, setUsername] = useState(dest?.username ?? '');
  const [tenant, setTenant] = useState(dest?.tenant ?? '');
  const [index, setIndex] = useState(dest?.index ?? '');
  const [caPem, setCaPem] = useState(dest?.ca_pem ?? '');
  const [cats, setCats] = useState<AuditCategory[]>(dest?.categories ?? []);
  const slugOf = (id?: string) => orgs.data?.items.find((o) => o.id === id)?.slug ?? '';
  // null until edited: an existing destination keeps its source organization,
  // even while the organizations are still loading or failed to load.
  const [orgEdit, setOrg] = useState<string | null>(null);
  const org = orgEdit ?? (dest?.source_org_id ? slugOf(dest.source_org_id) : '');
  const [fromStart, setFromStart] = useState(false);
  const orgId = org.trim() === '' ? undefined : orgs.data?.items.find((o) => o.slug === org.trim())?.id;
  const okOrg = (dest !== undefined && orgEdit === null) || org.trim() === '' || orgId !== undefined;
  const okEndpoint = validEndpoint(kind, endpoint.trim());
  const auths = authsOf(kind);
  const busy = create.isPending || update.isPending;
  const error = create.error ?? update.error;
  const http = kind !== 'syslog';
  const hint = kind === 'syslog' ? 'aexp.syslogHint' : kind === 'jetstream' ? 'aexp.jetstreamHint' : 'aexp.httpHint';
  const search = kind === 'elasticsearch' || kind === 'opensearch';
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const a = auths.includes(auth) ? auth : 'none';
    const body = {
      name: name.trim(),
      kind,
      endpoint: endpoint.trim(),
      auth: a,
      username: a === 'basic' ? username.trim() : '',
      tenant: kind === 'loki' ? tenant.trim() : '',
      index: search ? index.trim() : '',
      ca_pem: caPem.trim() ? `${caPem.trim()}\n` : '',
      categories: cats,
    };
    if (!dest) {
      create.mutate({ ...body, ...(orgId ? { source_org_id: orgId } : {}), ...(fromStart ? { from_start: true } : {}) }, { onSuccess: (d) => { onDone(d.id); } });
      return;
    }
    const source = orgEdit === null ? {} : orgId ? { source_org_id: orgId } : { all_organizations: true };
    const upd: AuditDestinationUpdate = { ...body, ...source };
    update.mutate({ id: dest.id, body: upd }, { onSuccess: () => { onDone(dest.id); } });
  };
  const idp = dest ? 'ea' : 'na';
  const title = dest ? t('aexp.edit') : t('aexp.new');
  const toggle = (c: AuditCategory) => { setCats((cs) => (cs.includes(c) ? cs.filter((x) => x !== c) : [...cs, c])); };
  return (
    <form className="pn" aria-label={title} onSubmit={submit} autoComplete="off">
      <div className="sec"><b>{title}</b></div>
      <div className="form">
        <label htmlFor={`${idp}-name`} className="d">{t('aexp.name')}</label>
        <input id={`${idp}-name`} className="box" required maxLength={200} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
        <label htmlFor={`${idp}-kind`} className="d">{t('aexp.kind')}</label>
        <select id={`${idp}-kind`} className="box" value={kind} onChange={(e) => { setKind(e.target.value as AuditKind); }}>
          {KINDS.map((k) => <option key={k} value={k}>{t(`aexp.kind.${k}`)}</option>)}
        </select>
        <label htmlFor={`${idp}-ep`} className="d">{t('aexp.endpoint')}</label>
        <input
          id={`${idp}-ep`}
          className="box"
          required
          maxLength={2048}
          spellCheck={false}
          placeholder={placeholder(kind)}
          aria-invalid={endpoint.trim() !== '' && !okEndpoint}
          value={endpoint}
          onChange={(e) => { setEndpoint(e.target.value); }}
        />
        <label htmlFor={`${idp}-org`} className="d">{t('aexp.org')}</label>
        <div>
          <input
            id={`${idp}-org`}
            className="box"
            list={`${idp}-orgs`}
            maxLength={63}
            spellCheck={false}
            placeholder={t('aexp.allOrgs')}
            aria-invalid={!okOrg}
            value={org}
            onChange={(e) => { setOrg(e.target.value); }}
          />
          <datalist id={`${idp}-orgs`}>
            {(orgs.data?.items ?? []).map((o) => <option key={o.id} value={o.slug}>{o.display_name}</option>)}
          </datalist>
        </div>
        <span className="d">{t('aexp.categories')}</span>
        <div role="group" aria-label={t('aexp.categories')}>
          {CATEGORIES.map((c) => (
            <label key={c} className="chk">
              <input type="checkbox" checked={cats.includes(c)} onChange={() => { toggle(c); }} /> {t(`aexp.cat.${c}`)}
            </label>
          ))}
          <p className="f">{t('aexp.categoriesHint')}</p>
        </div>
        {http && (
          <>
            <label htmlFor={`${idp}-auth`} className="d">{t('aexp.auth')}</label>
            <select id={`${idp}-auth`} className="box" value={auths.includes(auth) ? auth : 'none'} onChange={(e) => { setAuth(e.target.value as AuditAuth); }}>
              {auths.map((a) => <option key={a} value={a}>{t(`aexp.auth.${a}`)}</option>)}
            </select>
            {auth === 'basic' && (
              <>
                <label htmlFor={`${idp}-user`} className="d">{t('aexp.username')}</label>
                <input id={`${idp}-user`} className="box" required maxLength={256} value={username} onChange={(e) => { setUsername(e.target.value); }} />
              </>
            )}
          </>
        )}
        {kind === 'loki' && (
          <>
            <label htmlFor={`${idp}-tenant`} className="d">{t('aexp.tenant')}</label>
            <input id={`${idp}-tenant`} className="box" maxLength={256} value={tenant} onChange={(e) => { setTenant(e.target.value); }} />
          </>
        )}
        {search && (
          <>
            <label htmlFor={`${idp}-index`} className="d">{t('aexp.index')}</label>
            <input id={`${idp}-index`} className="box" maxLength={255} placeholder="bastionos-audit" spellCheck={false} value={index} onChange={(e) => { setIndex(e.target.value); }} />
          </>
        )}
        <label htmlFor={`${idp}-ca`} className="d">{t('aexp.ca')}</label>
        <textarea id={`${idp}-ca`} className="box" rows={3} spellCheck={false} maxLength={65536} placeholder="-----BEGIN CERTIFICATE-----" value={caPem} onChange={(e) => { setCaPem(e.target.value); }} />
        {!dest && (
          <label className="full chk">
            <input type="checkbox" checked={fromStart} onChange={(e) => { setFromStart(e.target.checked); }} /> {t('aexp.fromStart')}
          </label>
        )}
        <p className="full f">{t(hint)}</p>
        {error && (
          <div className="full">
            <ErrorLine error={error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={busy || !name.trim() || !okEndpoint || !okOrg || (auth === 'basic' && http && !username.trim())}>
            {dest ? t('common.save') : t('common.create')} ↵
          </button>
          <button className="btn" type="button" onClick={() => { onDone(dest?.id); }}>{t('common.cancel')}</button>
        </div>
      </div>
    </form>
  );
}

function DestinationPanel({ d, write, onClose }: { d: AuditDestination; write: boolean; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const orgs = useAllOrganizations();
  const [editing, setEditing] = useState(false);
  const [secret, setSecret] = useState('');
  const update = useUpdateAuditDestination();
  const del = useDeleteAuditDestination();
  const setSec = useSetAuditSecret();
  const test = useTestAuditDestination();
  if (editing) return <DestinationForm dest={d} onDone={() => { setEditing(false); }} />;
  const error = update.error ?? del.error ?? setSec.error ?? test.error;
  const active = d.status === 'active';
  const org = d.source_org_id ? (orgs.data?.items.find((o) => o.id === d.source_org_id)?.display_name ?? d.source_org_id) : t('aexp.allOrgs');
  return (
    <section className="pn" aria-label={d.name}>
      <div className="sec">
        <b>{d.name}</b>
        <span className="r actions">
          {write && <button type="button" className="btn" onClick={() => { setEditing(true); }}>{t('common.edit')}</button>}
          <button type="button" className="btn" onClick={onClose}>{t('common.close')}</button>
        </span>
      </div>
      {error && <ErrorLine error={error} />}
      {d.failing_since && (
        <p className="pad bad" role="alert">
          {t('aexp.failingSince', { at: fmt.dateTime(d.failing_since) })} {d.last_error}
        </p>
      )}
      <div className="kv">
        <span>{t('aexp.state')}</span>
        <span><Health d={d} /></span>
        <span>{t('aexp.kind')}</span>
        <span>{t(`aexp.kind.${d.kind}`)}</span>
        <span>{t('aexp.endpoint')}</span>
        <span><code>{d.endpoint}</code></span>
        <span>{t('aexp.org')}</span>
        <span>{org}</span>
        <span>{t('aexp.categories')}</span>
        <span>{d.categories.length ? d.categories.map((c) => t(`aexp.cat.${c}`)).join(', ') : t('aexp.allEvents')}</span>
        <span>{t('aexp.auth')}</span>
        <span>
          {t(`aexp.auth.${d.auth}`)}
          {d.username ? ` · ${d.username}` : ''}
          {d.auth !== 'none' && (d.has_secret ? ` · ${t('aexp.secretSet')}` : <span className="bad"> · {t('aexp.secretMissing')}</span>)}
        </span>
        {d.tenant && (<><span>{t('aexp.tenant')}</span><span>{d.tenant}</span></>)}
        {(d.kind === 'elasticsearch' || d.kind === 'opensearch') && (<><span>{t('aexp.index')}</span><span><code>{(d.index || 'bastionos-audit') + '-*'}</code></span></>)}
        <span>{t('aexp.lastDelivery')}</span>
        <span>{d.last_delivery_at ? fmt.dateTime(d.last_delivery_at) : '—'}</span>
        <span>{t('aexp.delivered')}</span>
        <span>{fmt.number(d.delivered)}</span>
        <span>{t('aexp.backlog')}</span>
        <span className={d.backlog > 0 ? 'bad' : ''}>{fmt.number(d.backlog)}</span>
        <span>{t('aexp.lastError')}</span>
        <span>{d.last_error ? `${d.last_error_at ? fmt.dateTime(d.last_error_at) : ''} ${d.last_error}` : '—'}</span>
        <span>{t('aexp.startAt')}</span>
        <span>{fmt.dateTime(d.start_at)}</span>
      </div>
      <ClientCertificate d={d} write={write} />
      {write && (
        <div className="pad">
          {d.auth !== 'none' && (
            <form
              className="actions"
              onSubmit={(e) => {
                e.preventDefault();
                if (secret) setSec.mutate({ id: d.id, secret }, { onSuccess: () => { setSecret(''); } });
              }}
            >
              {d.auth === 'creds' ? (
                <textarea
                  className="box"
                  rows={4}
                  spellCheck={false}
                  aria-label={t('aexp.secret.creds')}
                  placeholder="-----BEGIN NATS USER JWT-----"
                  maxLength={4096}
                  value={secret}
                  onChange={(e) => { setSecret(e.target.value); }}
                />
              ) : (
                <input
                  type="password"
                  className="box"
                  aria-label={t(`aexp.secret.${d.auth}`)}
                  placeholder={t(`aexp.secret.${d.auth}`)}
                  autoComplete="new-password"
                  maxLength={4096}
                  value={secret}
                  onChange={(e) => { setSecret(e.target.value); }}
                />
              )}
              <button type="submit" className="btn" disabled={!secret || setSec.isPending}>{t('aexp.setSecret')}</button>
            </form>
          )}
          <p className="actions">
            <button type="button" className="btn" disabled={test.isPending} onClick={() => { test.mutate(d.id); }}>{t('aexp.test')}</button>
            <button
              type="button"
              className="btn"
              disabled={update.isPending}
              onClick={() => { update.mutate({ id: d.id, body: { status: active ? 'disabled' : 'active' } }); }}
            >
              {active ? t('aexp.disable') : t('aexp.enable')}
            </button>
            <DeleteButton label={t('common.delete')} confirm={t('aexp.deleteConfirm')} busy={del.isPending} onDelete={() => { del.mutate(d.id, { onSuccess: onClose }); }} />
          </p>
          {test.data && (
            <p role="status" className={test.data.delivered ? 'go' : 'bad'}>
              {test.data.delivered ? t('aexp.testOk') : t('aexp.testFailed', { error: test.data.error ?? '' })}
            </p>
          )}
        </div>
      )}
    </section>
  );
}

export function AuditExportPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { permissions } = useSession();
  const write = permissions.has('installation:audit-export:write');
  const list = useAuditDestinations();
  const [params, setParams] = useSearchParams();
  const creating = params.get('new') === '1' && write;
  const items = list.data?.items ?? [];
  const selected = items.find((d) => d.id === params.get('d'));
  const open = (id?: string) => { setParams(id ? { d: id } : {}, { replace: true }); };
  return (
    <>
      <div className="head">
        <h1>{t('aexp.title')}</h1>
        <span className="d">{t('aexp.subtitle')}</span>
        {write && (
          <span className="r actions">
            <button className="btn pri" type="button" onClick={() => { setParams({ new: '1' }, { replace: true }); }}>+ {t('aexp.new')}</button>
          </span>
        )}
      </div>
      <p className="pad f">{t('aexp.intro')}</p>
      {creating && <DestinationForm onDone={open} />}
      {list.isError && <ErrorLine error={list.error} />}
      {list.isPending ? (
        <Loading />
      ) : (
        <div className={selected ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('aexp.name')}</th>
                  <th>{t('aexp.state')}</th>
                  <th>{t('aexp.kind')}</th>
                  <th>{t('aexp.lastDelivery')}</th>
                  <th className="num">{t('aexp.backlog')}</th>
                </tr>
              </thead>
              <tbody>
                {items.length === 0 && (
                  <tr><td colSpan={5} className="empty">{t('aexp.none')}</td></tr>
                )}
                {items.map((d) => (
                  <tr key={d.id} className={`row${d.id === selected?.id ? ' sel' : ''}`} aria-selected={d.id === selected?.id} onClick={() => { open(d.id); }}>
                    <td>
                      <a className="b" href={`?d=${d.id}`} onClick={(e) => { e.preventDefault(); open(d.id); }}>{d.name}</a>
                    </td>
                    <td><Health d={d} /></td>
                    <td>{t(`aexp.kind.${d.kind}`)}</td>
                    <td>{d.last_delivery_at ? fmt.dateTime(d.last_delivery_at) : '—'}</td>
                    <td className={`num${d.backlog > 0 ? ' bad' : ''}`}>{fmt.number(d.backlog)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selected && <DestinationPanel key={selected.id} d={selected} write={write} onClose={() => { open(); }} />}
        </div>
      )}
    </>
  );
}
