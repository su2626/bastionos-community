// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { AccountCombo, ConnectorCombo } from '../components/ZoneCombo';
import { DeleteButton, ErrorLine, Loading } from '../components/ui';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import { useCreateZone, useDeleteZone, useUpdateZone, useZone, useZones, type Zone } from '../lib/zones';

/*
 * Zones: assets the gateways do not reach directly. They go through a jump
 * host (ADR-0040), signed in on it as the zone's jump account, or through a
 * site connector (ADR-0042) that dialled out from the zone's network. The
 * users need no right on either.
 */

function usePerms() {
  const { org, permissions } = useSession();
  return { org: org?.id ?? '', write: permissions.has('assets:write') || permissions.has('installation:organizations:write') };
}

function ZoneForm({ org, zone, onDone }: { org: string; zone?: Zone; onDone: (id?: string) => void }) {
  const t = useT();
  const create = useCreateZone(org);
  const update = useUpdateZone(org);
  const [name, setName] = useState(zone?.name ?? '');
  const [description, setDescription] = useState(zone?.description ?? '');
  const [way, setWay] = useState<'jump' | 'connector'>(zone?.connector_id ? 'connector' : 'jump');
  const [jump, setJump] = useState(zone?.jump_account_id ?? '');
  const [jumpLabel, setJumpLabel] = useState(zone?.jump_account_id ? `${zone.jump_username ?? ''}@${zone.jump_asset_name ?? ''}` : '');
  const [connector, setConnector] = useState(zone?.connector_id ?? '');
  const chosen = way === 'jump' ? jump : connector;
  const busy = create.isPending || update.isPending;
  const error = create.error ?? update.error;
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!chosen) return;
    const through = way === 'jump' ? { jump_account_id: jump } : { connector_id: connector };
    if (!zone) {
      create.mutate(
        { name: name.trim(), ...through, ...(description.trim() ? { description: description.trim() } : {}) },
        { onSuccess: (z) => { onDone(z.id); } },
      );
      return;
    }
    const body = {
      ...(name.trim() !== zone.name ? { name: name.trim() } : {}),
      ...(description.trim() !== zone.description ? { description: description.trim() } : {}),
      ...(chosen !== (way === 'jump' ? zone.jump_account_id : zone.connector_id) ? through : {}),
    };
    if (Object.keys(body).length === 0) {
      onDone(zone.id);
      return;
    }
    update.mutate({ id: zone.id, body }, { onSuccess: () => { onDone(zone.id); } });
  };
  const idp = zone ? 'ez' : 'nz';
  return (
    <form className="pn" aria-label={zone ? t('zones.edit') : t('zones.new')} onSubmit={submit} autoComplete="off">
      <div className="sec"><b>{zone ? t('zones.edit') : t('zones.new')}</b></div>
      <div className="form">
        <label htmlFor={`${idp}-name`} className="d">{t('zones.name')}</label>
        <input id={`${idp}-name`} className="box" required maxLength={200} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
        <span className="d" id={`${idp}-way`}>{t('zones.way')}</span>
        <span className="actions" role="radiogroup" aria-labelledby={`${idp}-way`}>
          {(['jump', 'connector'] as const).map((w) => (
            <label key={w}>
              <input type="radio" name={`${idp}-way`} checked={way === w} onChange={() => { setWay(w); }} /> {t(w === 'jump' ? 'zones.wayJump' : 'zones.wayConnector')}
            </label>
          ))}
        </span>
        {way === 'jump' ? (
          <>
            <label htmlFor={`${idp}-jump`} className="d">{t('zones.jump')}</label>
            <AccountCombo
              org={org}
              id={`${idp}-jump`}
              label={t('zones.jump')}
              value={jump}
              valueLabel={jumpLabel}
              onChange={(id, label) => { setJump(id); setJumpLabel(label); }}
            />
            <span />
            <p className="f">{t('zones.jumpHint')}</p>
          </>
        ) : (
          <>
            <label htmlFor={`${idp}-connector`} className="d">{t('zones.connector')}</label>
            <ConnectorCombo org={org} id={`${idp}-connector`} label={t('zones.connector')} value={connector} onChange={setConnector} />
            <span />
            <p className="f">{t('zones.connectorHint')}</p>
          </>
        )}
        <label htmlFor={`${idp}-desc`} className="d">{t('assets.description')}</label>
        <input id={`${idp}-desc`} className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
        {error && (
          <div className="full">
            <ErrorLine error={error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={busy || !chosen}>{zone ? t('common.save') : t('common.create')} ↵</button>
          <button className="btn" type="button" onClick={() => { onDone(zone?.id); }}>{t('common.cancel')}</button>
        </div>
      </div>
    </form>
  );
}

function ZonePanel({ org, zone, write, onClose }: { org: string; zone: Zone; write: boolean; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const [editing, setEditing] = useState(false);
  const del = useDeleteZone(org);
  if (editing) return <ZoneForm org={org} zone={zone} onDone={() => { setEditing(false); }} />;
  return (
    <section className="pn" aria-label={zone.name}>
      <div className="sec">
        <b>{zone.name}</b>
        <span className="r actions">
          {write && (
            <>
              <button type="button" className="btn" onClick={() => { setEditing(true); }}>{t('common.edit')}</button>
              <DeleteButton label={t('common.delete')} confirm={t('zones.deleteConfirm')} busy={del.isPending} onDelete={() => { del.mutate(zone.id, { onSuccess: onClose }); }} />
            </>
          )}
          <button type="button" className="btn" onClick={onClose}>{t('common.close')}</button>
        </span>
      </div>
      {del.isError && <ErrorLine error={del.error} />}
      <div className="kv">
        {zone.connector_id ? (
          <>
            <span>{t('zones.connector')}</span>
            <span>
              <Link to={`/admin/connectors?c=${zone.connector_id}`}>{zone.connector_name}</Link>
            </span>
          </>
        ) : (
          <>
            <span>{t('zones.jump')}</span>
            <span>
              {zone.jump_username}@<Link to={`/admin/assets/${zone.jump_asset_id ?? ''}`}>{zone.jump_asset_name}</Link>
            </span>
          </>
        )}
        <span>{t('zones.assets')}</span>
        <span>
          <Link to={`/admin/assets?zone=${zone.id}`}>{t('zones.assetsCount', { n: zone.assets })}</Link>
        </span>
        <span>{t('assets.description')}</span>
        <span>{zone.description || <span className="f">—</span>}</span>
        <span>{t('assets.updated')}</span>
        <span>{fmt.dateTime(zone.updated_at)}</span>
      </div>
    </section>
  );
}

export function ZonesPage() {
  const t = useT();
  const p = usePerms();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);
  const needle = useDebounced(q.trim(), 250);
  const zones = useZones(p.org, needle, cursors[cursors.length - 1]);
  const items = zones.data?.items ?? [];
  const next = zones.data?.next_cursor;
  const creating = params.get('new') === '1' && p.write;
  const selectedId = params.get('z') ?? '';
  const one = useZone(p.org, selectedId);
  const selected = one.data;
  const open = (id?: string) => { setParams(id ? { z: id } : {}, { replace: true }); };
  return (
    <>
      <div className="head">
        <h1>{t('zones.title')}</h1>
        <span className="d">{t('zones.subtitle')}</span>
        {p.write && (
          <span className="r actions">
            <button className="btn pri" type="button" onClick={() => { setParams({ new: '1' }, { replace: true }); }}>+ {t('zones.new')}</button>
          </span>
        )}
      </div>
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input value={q} onChange={(e) => { setQ(e.target.value); setCursors([]); }} placeholder={t('zones.filter')} aria-label={t('zones.filter')} maxLength={200} />
      </div>
      {creating && <ZoneForm org={p.org} onDone={open} />}
      {zones.isError && <ErrorLine error={zones.error} />}
      {zones.isPending ? (
        <Loading />
      ) : (
        <div className={selected ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('zones.name')}</th>
                  <th>{t('zones.wayColumn')}</th>
                  <th className="num">{t('zones.assets')}</th>
                </tr>
              </thead>
              <tbody>
                {items.length === 0 && (
                  <tr><td colSpan={3} className="empty">{t('zones.none')}</td></tr>
                )}
                {items.map((z) => (
                  <tr key={z.id} className={`row${z.id === selected?.id ? ' sel' : ''}`} aria-selected={z.id === selected?.id} onClick={() => { open(z.id); }}>
                    <td>
                      <a className="b" href={`?z=${z.id}`} onClick={(e) => { e.preventDefault(); open(z.id); }}>{z.name}</a>
                    </td>
                    <td>{z.connector_id ? t('zones.throughConnector', { name: z.connector_name ?? '' }) : `${z.jump_username ?? ''}@${z.jump_asset_name ?? ''}`}</td>
                    <td className="num">{z.assets}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="actions pad-top pad">
              <button type="button" className="btn" disabled={cursors.length === 0} onClick={() => { setCursors((c) => c.slice(0, -1)); }}>‹</button>
              <button type="button" className="btn" disabled={!next} onClick={() => { if (next) setCursors((c) => [...c, next]); }}>›</button>
            </div>
          </div>
          {selected && <ZonePanel key={selected.id} org={p.org} zone={selected} write={p.write} onClose={() => { open(); }} />}
        </div>
      )}
    </>
  );
}
