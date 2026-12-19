// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import type { Schemas } from '../lib/http';
import { useUpdateAsset } from '../lib/inventory';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { ErrorLine } from './ui';

type Asset = Schemas['Asset'];
type Check = NonNullable<Asset['rdp_certificate_check']>;

const CHECKS: Record<Check, Key> = {
  first_use: 'assets.rdpCheck.first_use',
  pinned: 'assets.rdpCheck.pinned',
  authority: 'assets.rdpCheck.authority',
};

/**
 * How the RDP certificate of an asset is checked (ADR-0135): trusted on
 * first use, a fingerprint pinned by an administrator, or a chain to an
 * authority for the asset's name. Changed in place with the right.
 */
export function RDPCheckPanel({ org, asset, canWrite }: { org: string; asset: Asset; canWrite: boolean }) {
  const t = useT();
  const update = useUpdateAsset(org, asset.id);
  const current: Check = asset.rdp_certificate_check ?? 'first_use';
  const [editing, setEditing] = useState(false);
  const [check, setCheck] = useState<Check>(current);
  const [pin, setPin] = useState('');
  const [ca, setCA] = useState(asset.rdp_certificate_ca ?? '');
  const [name, setName] = useState(asset.rdp_certificate_name ?? '');

  if (!editing) {
    return (
      <span>
        {t(CHECKS[current])}
        {current === 'authority' && asset.rdp_certificate_name && <code className="fp"> {asset.rdp_certificate_name}</code>}{' '}
        {canWrite && (
          <button type="button" className="btn" aria-label={t('assets.rdpCheckEdit')} onClick={() => { setEditing(true); }}>
            {t('common.edit')}
          </button>
        )}
      </span>
    );
  }
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const body: Schemas['AssetUpdate'] = { rdp_certificate_check: check };
    if (check === 'pinned' && pin.trim()) body.rdp_certificate_pin = pin.trim();
    if (check === 'authority') {
      body.rdp_certificate_ca = ca.trim();
      body.rdp_certificate_name = name.trim();
    }
    update.mutate(body, { onSuccess: () => { setEditing(false); setPin(''); } });
  };
  return (
    <form onSubmit={submit} aria-label={t('assets.rdpCheck')} className="form">
      <label htmlFor="rdp-check" className="d">
        {t('assets.rdpCheck')}
      </label>
      <select id="rdp-check" className="box" value={check} onChange={(e) => { setCheck(e.target.value as Check); }}>
        {(Object.keys(CHECKS) as Check[]).map((c) => (
          <option key={c} value={c}>
            {t(CHECKS[c])}
          </option>
        ))}
      </select>
      {check === 'pinned' && (
        <>
          <label htmlFor="rdp-pin" className="d">
            {t('assets.rdpPin')}
          </label>
          <input id="rdp-pin" className="box mono" maxLength={120} spellCheck={false} placeholder={asset.rdp_certificate_fingerprint ?? 'SHA256:…'}
            required={!asset.rdp_certificate_fingerprint} value={pin} onChange={(e) => { setPin(e.target.value); }} />
        </>
      )}
      {check === 'authority' && (
        <>
          <label htmlFor="rdp-ca" className="d">
            {t('assets.rdpCA')}
          </label>
          <textarea id="rdp-ca" className="box mono" rows={4} spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----"
            value={ca} onChange={(e) => { setCA(e.target.value); }} />
          <label htmlFor="rdp-name" className="d">
            {t('assets.rdpName')}
          </label>
          <input id="rdp-name" className="box" maxLength={253} spellCheck={false} placeholder={asset.address} value={name} onChange={(e) => { setName(e.target.value); }} />
        </>
      )}
      {update.isError && <ErrorLine error={update.error} />}
      <span />
      <span className="actions">
        <button type="submit" className="btn pri" disabled={update.isPending}>
          {t('common.save')}
        </button>
        <button type="button" className="btn" onClick={() => { setEditing(false); }}>
          {t('common.cancel')}
        </button>
      </span>
    </form>
  );
}
