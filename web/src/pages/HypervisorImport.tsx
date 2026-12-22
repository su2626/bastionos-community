// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useState, type SyntheticEvent } from 'react';
import { Link } from 'react-router';
import { TagChips, TagInput } from '../components/Tags';
import { ErrorLine } from '../components/ui';
import { ZoneCombo } from '../components/ZoneCombo';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { nodePaths, useNodes, usePlatforms } from '../lib/inventory';
import {
  HYPERVISOR_KINDS,
  HYPERVISOR_URL_EXAMPLE,
  importable,
  useImportHypervisor,
  usePreviewHypervisor,
  type HypervisorCertificate,
  type HypervisorImportResult,
  type HypervisorKind,
  type HypervisorMachine,
} from '../lib/hypervisors';

/** What an administrator may change of a machine before importing it. */
interface Edit {
  name: string;
  address: string;
  platform: string;
}

type Result = HypervisorImportResult['results'][number];

function errorKey(code: string): Key {
  const known: Record<string, Key> = {
    HYPERVISOR_UNREACHABLE: 'hv.err.unreachable',
    HYPERVISOR_TLS_FAILED: 'hv.err.tls',
    HYPERVISOR_UNAUTHORIZED: 'hv.err.unauthorized',
    HYPERVISOR_BAD_RESPONSE: 'hv.err.badResponse',
    HYPERVISOR_TOO_MANY_MACHINES: 'hv.err.tooMany',
    HYPERVISOR_ADDRESS_FORBIDDEN: 'hv.err.forbidden',
    HYPERVISOR_INVALID: 'hv.err.invalid',
    ASSET_NAME_TAKEN: 'hv.res.nameTaken',
    VALIDATION_FAILED: 'hv.res.invalid',
    NOT_FOUND: 'hv.res.notFound',
    ASSET_LIMIT_REACHED: 'hv.res.limit',
    NOT_TRIED: 'hv.res.notTried',
    EDITION_REQUIRED: 'hv.res.edition',
  };
  return known[code] ?? 'common.error';
}

/** A certificate the hypervisor presents and the bastion does not trust. */
function Untrusted({ cert, onTrust }: { cert: HypervisorCertificate; onTrust: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  return (
    <div className="full callout bad" role="alert">
      <p>{t('hv.untrusted')}</p>
      <dl className="kv">
        <dt>{t('hv.certFingerprint')}</dt>
        <dd>
          <code>{cert.fingerprint}</code>
        </dd>
        <dt>{t('hv.certSubject')}</dt>
        <dd>{cert.subject}</dd>
        <dt>{t('hv.certIssuer')}</dt>
        <dd>{cert.issuer}</dd>
        {cert.names.length > 0 && (
          <>
            <dt>{t('hv.certNames')}</dt>
            <dd>{cert.names.join(', ')}</dd>
          </>
        )}
        <dt>{t('hv.certExpires')}</dt>
        <dd>{fmt.date(cert.not_after)}</dd>
      </dl>
      <p className="f">{t('hv.trustHint')}</p>
      <button className="btn" type="button" onClick={onTrust}>
        {t('hv.trust')}
      </button>
    </div>
  );
}

/**
 * Reads a Proxmox VE cluster or VMware vSphere once and imports the
 * machines chosen as assets (ADR-0121). The credential stays in this form
 * and is sent with each reading; the bastion does not keep it.
 */
export function HypervisorImport({ org, onClose }: { org: string; onClose: () => void }) {
  const t = useT();
  const platforms = usePlatforms();
  const nodes = useNodes(org);
  const preview = usePreviewHypervisor(org);
  const run = useImportHypervisor(org);
  const [kind, setKind] = useState<HypervisorKind>('proxmox');
  const [url, setUrl] = useState('');
  const [username, setUsername] = useState('');
  const [secret, setSecret] = useState('');
  const [ca, setCa] = useState('');
  const [fingerprint, setFingerprint] = useState('');
  const [node, setNode] = useState('');
  const [zone, setZone] = useState('');
  const [tags, setTags] = useState<string[]>([]);
  const [text, setText] = useState('');
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [edits, setEdits] = useState<Record<string, Edit>>({});
  const [results, setResults] = useState<Record<string, Result>>({});
  const paths = [...nodePaths(nodes.data?.items ?? []).entries()].sort((a, b) => a[1].localeCompare(b[1]));

  const machines = useMemo(() => preview.data?.machines ?? [], [preview.data]);
  const failure = preview.data?.error;
  const edit = (m: HypervisorMachine): Edit => edits[m.key] ?? { name: m.name, address: m.address, platform: m.platform };
  const q = text.trim().toLowerCase();
  const list = q === '' ? machines : machines.filter((m) => `${edit(m).name} ${edit(m).address} ${m.host}`.toLowerCase().includes(q));
  const chosen = machines.filter((m) => selected.has(m.key));
  const ready = chosen.filter((m) => edit(m).name.trim() !== '' && edit(m).address.trim() !== '');
  const allChecked = list.length > 0 && list.every((m) => selected.has(m.key));

  const read = (pin = fingerprint) => {
    setResults({});
    preview.mutate(
      { kind, url: url.trim(), username: username.trim(), secret, ...(ca.trim() ? { ca_pem: ca } : {}), ...(pin ? { fingerprint: pin } : {}) },
      {
        onSuccess: (p) => {
          setEdits({});
          setSelected(new Set(p.machines.filter(importable).map((m) => m.key)));
        },
      },
    );
  };
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    read();
  };
  const changeKind = (k: HypervisorKind) => {
    setKind(k);
    setFingerprint('');
    preview.reset();
  };
  const toggle = (key: string) => {
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(key)) n.delete(key);
      else n.add(key);
      return n;
    });
  };
  const setEdit = (m: HypervisorMachine, change: Partial<Edit>) => {
    setEdits((all) => ({ ...all, [m.key]: { ...edit(m), ...change } }));
  };
  const doImport = () => {
    run.mutate(
      {
        kind,
        url: url.trim(),
        machines: ready.map((m) => {
          const e = edit(m);
          return { key: m.key, name: e.name.trim(), address: e.address.trim(), platform: e.platform, ...(m.description ? { description: m.description } : {}) };
        }),
        ...(node ? { node_id: node } : {}),
        ...(zone ? { zone_id: zone } : {}),
        ...(tags.length ? { tags } : {}),
      },
      {
        onSuccess: (r) => {
          setResults(Object.fromEntries(r.results.map((x) => [x.key, x])));
          // What was imported leaves the selection; what failed stays, to be corrected.
          setSelected(new Set(r.results.filter((x) => x.outcome === 'failed').map((x) => x.key)));
        },
      },
    );
  };
  const counts = Object.values(results).reduce<Partial<Record<Result['outcome'], number>>>(
    (c, r) => ({ ...c, [r.outcome]: (c[r.outcome] ?? 0) + 1 }),
    {},
  );

  return (
    <div className="pn" aria-label={t('hv.title')}>
      <form onSubmit={submit} className="form" autoComplete="off" aria-label={t('hv.connect')}>
        <div className="full sec">
          <b>{t('hv.title')}</b>
          <span className="r">
            <button className="btn" type="button" onClick={onClose}>
              {t('common.close')}
            </button>
          </span>
        </div>
        <p className="full f">{t('hv.intro')}</p>
        <label htmlFor="hv-kind" className="d">
          {t('hv.kind')}
        </label>
        <select id="hv-kind" className="box" value={kind} onChange={(e) => { changeKind(e.target.value as HypervisorKind); }}>
          {HYPERVISOR_KINDS.map((k) => (
            <option key={k} value={k}>
              {t(`hv.kind.${k}` as Key)}
            </option>
          ))}
        </select>
        <label htmlFor="hv-url" className="d">
          {t('hv.url')}
        </label>
        <input id="hv-url" className="box" required type="url" maxLength={500} spellCheck={false} placeholder={HYPERVISOR_URL_EXAMPLE[kind]} value={url}
          onChange={(e) => { setUrl(e.target.value); setFingerprint(''); }} />
        <label htmlFor="hv-user" className="d">
          {t(kind === 'proxmox' ? 'hv.tokenId' : 'hv.user')}
        </label>
        <input id="hv-user" className="box" required maxLength={300} spellCheck={false} value={username}
          placeholder={kind === 'proxmox' ? 'bastionos@pve!import' : 'readonly@vsphere.local'} onChange={(e) => { setUsername(e.target.value); }} />
        <label htmlFor="hv-secret" className="d">
          {t(kind === 'proxmox' ? 'hv.tokenSecret' : 'hv.password')}
        </label>
        <input id="hv-secret" className="box" required type="password" autoComplete="new-password" maxLength={1000} value={secret}
          onChange={(e) => { setSecret(e.target.value); }} />
        <p className="full f">{t(kind === 'proxmox' ? 'hv.hint.proxmox' : 'hv.hint.vmware')}</p>
        <label htmlFor="hv-ca" className="d">
          {t('hv.ca')}
        </label>
        <textarea id="hv-ca" className="box" rows={2} maxLength={65536} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----" value={ca}
          onChange={(e) => { setCa(e.target.value); }} />
        {fingerprint !== '' && (
          <p className="full f">
            {t('hv.pinned')} <code>{fingerprint}</code>
          </p>
        )}
        {failure?.certificate && failure.code === 'HYPERVISOR_TLS_FAILED' && fingerprint === '' && (
          <Untrusted
            cert={failure.certificate}
            onTrust={() => {
              const pin = failure.certificate?.fingerprint ?? '';
              setFingerprint(pin);
              read(pin);
            }}
          />
        )}
        {failure && !(failure.certificate && fingerprint === '') && (
          <p className="full callout bad" role="alert">
            {t(errorKey(failure.code))}
          </p>
        )}
        {preview.isError && (
          <div className="full">
            <ErrorLine error={preview.error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={preview.isPending}>
            {preview.isPending ? t('hv.reading') : t('hv.read')} ↵
          </button>
        </div>
      </form>

      {preview.isSuccess && !failure && (
        <>
          <div className="form">
            <div className="full sec">
              <b>{t('hv.found', { n: machines.length })}</b>
            </div>
            {machines.length === 0 && (
              <p className="full f callout" role="status">
                {t(`hv.empty.${kind}` as Key)}
              </p>
            )}
            <label htmlFor="hv-node" className="d">
              {t('assets.node')}
            </label>
            <select id="hv-node" className="box" value={node} onChange={(e) => { setNode(e.target.value); }}>
              <option value="">{t('assets.noNode')}</option>
              {paths.map(([id, path]) => (
                <option key={id} value={id}>
                  {path}
                </option>
              ))}
            </select>
            <label htmlFor="hv-zone" className="d">
              {t('zones.zone')}
            </label>
            <ZoneCombo org={org} id="hv-zone" label={t('zones.zone')} value={zone} onChange={setZone} />
            <span className="d">{t('tags.title')}</span>
            <span>
              <TagChips tags={tags} onRemove={(x) => { setTags((v) => v.filter((y) => y !== x)); }} />
              <TagInput label={t('tags.title')} suggestions={[]} onAdd={(x) => { setTags((v) => (v.includes(x) || v.length >= 20 ? v : [...v, x])); }} />
            </span>
            <p className="full f">{t('hv.updateNote')}</p>
          </div>
          <div className="pad actions">
            <input className="box" type="search" aria-label={t('hv.search')} placeholder={t('hv.search')} maxLength={200} value={text}
              onChange={(e) => { setText(e.target.value); }} />
            <span className="d">{t('hv.selected', { n: ready.length })}</span>
            {chosen.length > ready.length && <span className="f">{t('hv.needAddress', { n: chosen.length - ready.length })}</span>}
            <button className="btn pri" type="button" disabled={run.isPending || ready.length === 0} onClick={doImport}>
              {run.isPending ? t('hv.importing') : t('hv.import', { n: ready.length })}
            </button>
          </div>
          {run.isSuccess && (
            <p className="pad callout" role="status">
              {t('hv.done', { created: counts.created ?? 0, updated: counts.updated ?? 0, failed: counts.failed ?? 0 })}
            </p>
          )}
          {run.isError && <ErrorLine error={run.error} />}
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>
                    <input
                      type="checkbox"
                      aria-label={t('hv.selectAll')}
                      checked={allChecked}
                      onChange={() => {
                        setSelected((s) => {
                          const n = new Set(s);
                          for (const m of list) {
                            if (allChecked) n.delete(m.key);
                            else n.add(m.key);
                          }
                          return n;
                        });
                      }}
                    />
                  </th>
                  <th>{t('assets.name')}</th>
                  <th>{t('assets.address')}</th>
                  <th>{t('assets.platform')}</th>
                  <th>{t('hv.type')}</th>
                  <th>{t('hv.power')}</th>
                  <th>{t('hv.state')}</th>
                </tr>
              </thead>
              <tbody>
                {list.length === 0 && (
                  <tr>
                    <td colSpan={7} className="empty">
                      {t('hv.none')}
                    </td>
                  </tr>
                )}
                {list.map((m) => {
                  const e = edit(m);
                  const r = results[m.key];
                  return (
                    <tr key={m.key} className={selected.has(m.key) ? 'sel' : undefined}>
                      <td>
                        <input type="checkbox" aria-label={t('hv.select', { name: e.name })} checked={selected.has(m.key)} onChange={() => { toggle(m.key); }} />
                      </td>
                      <td>
                        <input className="box" aria-label={t('assets.name')} maxLength={200} value={e.name} onChange={(x) => { setEdit(m, { name: x.target.value }); }} />
                        {m.host && <div className="f">{t('hv.onNode', { node: m.host })}</div>}
                      </td>
                      <td>
                        <input className="box" aria-label={t('assets.address')} maxLength={253} spellCheck={false} value={e.address}
                          placeholder={t('hv.noAddress')} onChange={(x) => { setEdit(m, { address: x.target.value }); }} />
                      </td>
                      <td>
                        <select className="box" aria-label={t('assets.platform')} value={e.platform} onChange={(x) => { setEdit(m, { platform: x.target.value }); }}>
                          {platforms.data?.items
                            .filter((p) => ['linux', 'unix', 'windows', 'macos', 'network'].includes(p.id))
                            .map((p) => (
                              <option key={p.id} value={p.id}>
                                {p.display_name}
                              </option>
                            ))}
                        </select>
                      </td>
                      <td className="d">{t(m.type === 'container' ? 'hv.container' : 'hv.vm')}</td>
                      <td className="d">{m.power}</td>
                      <td className="d">
                        {r ? (
                          r.outcome === 'failed' ? (
                            <span className="bad">{t(errorKey(r.code ?? ''))}</span>
                          ) : (
                            <Link to={`/admin/assets/${r.asset_id ?? ''}`}>{t(r.outcome === 'created' ? 'hv.res.created' : 'hv.res.updated')}</Link>
                          )
                        ) : m.asset ? (
                          <Link to={`/admin/assets/${m.asset.id}`}>{t('hv.alreadyImported', { name: m.asset.name })}</Link>
                        ) : m.name_taken ? (
                          <span className="bad">{t('hv.nameTaken')}</span>
                        ) : (
                          <span className="f">{t('hv.new')}</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
