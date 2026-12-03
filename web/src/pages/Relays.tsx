// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { useSearchParams } from 'react-router';
import { DeleteButton, ErrorLine, Loading } from '../components/ui';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import { FINGERPRINT, PUBLIC_NAME, useCreateRelay, useDeleteRelay, useRelay, useRelays, useUpdateRelay, validAddress, type Relay, type RelayUpdate } from '../lib/relays';
import { useSession } from '../lib/session';

/*
 * Access relays (ADR-0043). A relay runs where the Internet reaches it and
 * the central BastionOS dials out to it: the administrator declares its
 * address and the fingerprint of its key, which the relay prints when it
 * starts. Until external members exist, nobody may sign in through one.
 */

function usePerms() {
  const { org, permissions } = useSession();
  return { org: org?.id ?? '', write: permissions.has('organization:update') || permissions.has('installation:organizations:write') };
}

function State({ relay }: { relay: Relay }) {
  const t = useT();
  if (relay.status !== 'active') return <span className="f">{t('relays.disabled')}</span>;
  if (relay.key_mismatch_at && !relay.connected) return <span className="bad">✕ {t('relays.mismatch')}</span>;
  return relay.connected ? <span className="go">● {t('relays.connected')}</span> : <span className="bad">○ {t('relays.disconnected')}</span>;
}

function RelayForm({ org, relay, onDone }: { org: string; relay?: Relay; onDone: (id?: string) => void }) {
  const t = useT();
  const create = useCreateRelay(org);
  const update = useUpdateRelay(org);
  const [name, setName] = useState(relay?.name ?? '');
  const [description, setDescription] = useState(relay?.description ?? '');
  const [address, setAddress] = useState(relay?.address ?? '');
  const [hostKey, setHostKey] = useState(relay?.host_key ?? '');
  const [publicName, setPublicName] = useState(relay?.public_name ?? '');
  const busy = create.isPending || update.isPending;
  const error = create.error ?? update.error;
  const okAddress = validAddress(address.trim());
  const okKey = FINGERPRINT.test(hostKey.trim());
  const okName = publicName.trim() === '' || PUBLIC_NAME.test(publicName.trim());
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const v = { name: name.trim(), description: description.trim(), address: address.trim(), host_key: hostKey.trim(), public_name: publicName.trim() };
    if (!relay) {
      create.mutate(
        {
          name: v.name,
          address: v.address,
          host_key: v.host_key,
          ...(v.description ? { description: v.description } : {}),
          ...(v.public_name ? { public_name: v.public_name } : {}),
        },
        { onSuccess: (r) => { onDone(r.id); } },
      );
      return;
    }
    const body: RelayUpdate = {
      ...(v.name !== relay.name ? { name: v.name } : {}),
      ...(v.description !== relay.description ? { description: v.description } : {}),
      ...(v.address !== relay.address ? { address: v.address } : {}),
      ...(v.host_key !== relay.host_key ? { host_key: v.host_key } : {}),
      ...(v.public_name !== (relay.public_name ?? '') ? { public_name: v.public_name } : {}),
    };
    if (Object.keys(body).length === 0) {
      onDone(relay.id);
      return;
    }
    update.mutate({ id: relay.id, body }, { onSuccess: () => { onDone(relay.id); } });
  };
  const idp = relay ? 'er' : 'nr';
  const title = relay ? t('relays.edit') : t('relays.new');
  return (
    <form className="pn" aria-label={title} onSubmit={submit} autoComplete="off">
      <div className="sec"><b>{title}</b></div>
      <div className="form">
        <label htmlFor={`${idp}-name`} className="d">{t('relays.name')}</label>
        <input id={`${idp}-name`} className="box" required maxLength={200} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
        <label htmlFor={`${idp}-addr`} className="d">{t('relays.address')}</label>
        <input
          id={`${idp}-addr`}
          className="box"
          required
          maxLength={261}
          placeholder="relay.example.com:7443"
          spellCheck={false}
          aria-invalid={address.trim() !== '' && !okAddress}
          value={address}
          onChange={(e) => { setAddress(e.target.value); }}
        />
        <label htmlFor={`${idp}-key`} className="d">{t('relays.hostKey')}</label>
        <input
          id={`${idp}-key`}
          className="box"
          required
          maxLength={60}
          placeholder="SHA256:…"
          spellCheck={false}
          aria-invalid={hostKey.trim() !== '' && !okKey}
          value={hostKey}
          onChange={(e) => { setHostKey(e.target.value); }}
        />
        <label htmlFor={`${idp}-pub`} className="d">{t('relays.publicName')}</label>
        <input
          id={`${idp}-pub`}
          className="box"
          maxLength={259}
          placeholder="access.example.com"
          spellCheck={false}
          aria-invalid={!okName}
          value={publicName}
          onChange={(e) => { setPublicName(e.target.value); }}
        />
        <label htmlFor={`${idp}-desc`} className="d">{t('assets.description')}</label>
        <input id={`${idp}-desc`} className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
        <p className="full f">{t('relays.keyHint')}</p>
        {error && (
          <div className="full">
            <ErrorLine error={error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={busy || !name.trim() || !okAddress || !okKey || !okName}>{relay ? t('common.save') : t('common.create')} ↵</button>
          <button className="btn" type="button" onClick={() => { onDone(relay?.id); }}>{t('common.cancel')}</button>
        </div>
      </div>
    </form>
  );
}

function RelayPanel({ org, relay, write, onClose }: { org: string; relay: Relay; write: boolean; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const [editing, setEditing] = useState(false);
  const update = useUpdateRelay(org);
  const del = useDeleteRelay(org);
  if (editing) return <RelayForm org={org} relay={relay} onDone={() => { setEditing(false); }} />;
  const error = update.error ?? del.error;
  const active = relay.status === 'active';
  return (
    <section className="pn" aria-label={relay.name}>
      <div className="sec">
        <b>{relay.name}</b>
        <span className="r actions">
          {write && <button type="button" className="btn" onClick={() => { setEditing(true); }}>{t('common.edit')}</button>}
          <button type="button" className="btn" onClick={onClose}>{t('common.close')}</button>
        </span>
      </div>
      {error && <ErrorLine error={error} />}
      {relay.key_mismatch_at && (
        <p className="pad bad" role="alert">{t('relays.mismatchHint', { at: fmt.dateTime(relay.key_mismatch_at) })}</p>
      )}
      <div className="kv">
        <span>{t('relays.state')}</span>
        <span><State relay={relay} /></span>
        <span>{t('relays.address')}</span>
        <span><code>{relay.address}</code></span>
        <span>{t('relays.hostKey')}</span>
        <span><code>{relay.host_key}</code></span>
        <span>{t('relays.publicName')}</span>
        <span>{relay.public_name ? <code>{relay.public_name}</code> : <span className="f">—</span>}</span>
        {relay.sso_redirect_uri && (
          <>
            <span>{t('relays.ssoRedirect')}</span>
            <span><code>{relay.sso_redirect_uri}</code></span>
          </>
        )}
        <span>{t('relays.connections')}</span>
        <span>{relay.connections}</span>
        <span>{t('assets.description')}</span>
        <span>{relay.description || <span className="f">—</span>}</span>
        <span>{t('assets.updated')}</span>
        <span>{fmt.dateTime(relay.updated_at)}</span>
      </div>
      <div className="wrap">
        <table aria-label={t('relays.links')}>
          <thead>
            <tr>
              <th>{t('relays.replica')}</th>
              <th>{t('relays.seen')}</th>
              <th className="num">{t('relays.connections')}</th>
            </tr>
          </thead>
          <tbody>
            {relay.links.length === 0 && (
              <tr><td colSpan={3} className="empty">{t('relays.noLink')}</td></tr>
            )}
            {relay.links.map((l) => (
              <tr key={l.instance}>
                <td>{l.instance}</td>
                <td>{fmt.dateTime(l.seen_at)}</td>
                <td className="num">{l.connections}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="pad">
        <p className="f">{t('relays.install')}</p>
        {write && (
          <p className="actions">
            <button
              type="button"
              className="btn"
              disabled={update.isPending}
              onClick={() => { update.mutate({ id: relay.id, body: { status: active ? 'disabled' : 'active' } }); }}
            >
              {active ? t('relays.disable') : t('relays.enable')}
            </button>
            <DeleteButton label={t('common.delete')} confirm={t('relays.deleteConfirm')} busy={del.isPending} onDelete={() => { del.mutate(relay.id, { onSuccess: onClose }); }} />
          </p>
        )}
      </div>
    </section>
  );
}

export function RelaysPage() {
  const t = useT();
  const p = usePerms();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);
  const needle = useDebounced(q.trim(), 250);
  const relays = useRelays(p.org, needle, cursors[cursors.length - 1]);
  const items = relays.data?.items ?? [];
  const next = relays.data?.next_cursor;
  const creating = params.get('new') === '1' && p.write;
  const selectedId = params.get('r') ?? '';
  const one = useRelay(p.org, selectedId);
  const selected = one.data;
  const open = (id?: string) => { setParams(id ? { r: id } : {}, { replace: true }); };
  return (
    <>
      <div className="head">
        <h1>{t('relays.title')}</h1>
        <span className="d">{t('relays.subtitle')}</span>
        {p.write && (
          <span className="r actions">
            <button className="btn pri" type="button" onClick={() => { setParams({ new: '1' }, { replace: true }); }}>+ {t('relays.new')}</button>
          </span>
        )}
      </div>
      <p className="pad hi">{t('relays.closed')}</p>
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input value={q} onChange={(e) => { setQ(e.target.value); setCursors([]); }} placeholder={t('relays.filter')} aria-label={t('relays.filter')} maxLength={200} />
      </div>
      {creating && <RelayForm org={p.org} onDone={open} />}
      {relays.isError && <ErrorLine error={relays.error} />}
      {relays.isPending ? (
        <Loading />
      ) : (
        <div className={selected ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('relays.name')}</th>
                  <th>{t('relays.state')}</th>
                  <th>{t('relays.address')}</th>
                  <th className="num">{t('relays.connections')}</th>
                </tr>
              </thead>
              <tbody>
                {items.length === 0 && (
                  <tr><td colSpan={4} className="empty">{t('relays.none')}</td></tr>
                )}
                {items.map((r) => (
                  <tr key={r.id} className={`row${r.id === selected?.id ? ' sel' : ''}`} aria-selected={r.id === selected?.id} onClick={() => { open(r.id); }}>
                    <td>
                      <a className="b" href={`?r=${r.id}`} onClick={(e) => { e.preventDefault(); open(r.id); }}>{r.name}</a>
                    </td>
                    <td><State relay={r} /></td>
                    <td><code>{r.address}</code></td>
                    <td className="num">{r.connections}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="actions pad-top pad">
              <button type="button" className="btn" disabled={cursors.length === 0} onClick={() => { setCursors((c) => c.slice(0, -1)); }}>‹</button>
              <button type="button" className="btn" disabled={!next} onClick={() => { if (next) setCursors((c) => [...c, next]); }}>›</button>
            </div>
          </div>
          {selected && <RelayPanel key={selected.id} org={p.org} relay={selected} write={p.write} onClose={() => { open(); }} />}
        </div>
      )}
    </>
  );
}
