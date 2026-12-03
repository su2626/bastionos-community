// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useDateFormat, useT } from '../lib/i18n';
import { runRotation, startRotation, useResolveRotation, useRotations, type RotationEvent } from '../lib/rotation';
import { ErrorLine } from './ui';

type Phase = 'idle' | 'starting' | 'running' | 'succeeded' | 'failed' | 'uncertain' | 'closed';

/**
 * Rotates the password (ADR-0070) or the SSH key (ADR-0085) of an
 * account through the gateway and lists its latest rotations; an
 * uncertain one is resolved here. With privileged accounts of the asset
 * offered (push, ADR-0086), the secret may be set through one of them
 * instead, the account created on the target first.
 */
export function RotationPanel({
  org,
  account,
  privileged = [],
  onDone,
}: {
  org: string;
  account: { id: string; username: string; credential_type?: string; has_secret?: boolean };
  privileged?: { id: string; username: string }[];
  onDone: () => void;
}) {
  const t = useT();
  const key = account.credential_type === 'ssh_key';
  const self = account.has_secret !== false;
  const [via, setVia] = useState(self ? '' : (privileged[0]?.id ?? ''));
  const [create, setCreate] = useState(false);
  const pushing = via !== '';
  const fmt = useDateFormat();
  const qc = useQueryClient();
  const rotations = useRotations(org, account.id);
  const resolve = useResolveRotation(org, account.id);
  const [phase, setPhase] = useState<Phase>('idle');
  const [error, setError] = useState<unknown>(null);
  const [gatewayError, setGatewayError] = useState('');
  const stop = useRef<(() => void) | null>(null);
  useEffect(() => () => stop.current?.(), []);

  const refresh = () => qc.invalidateQueries({ queryKey: ['rotations', org, account.id] });
  const begin = () => {
    setError(null);
    setGatewayError('');
    setPhase('starting');
    startRotation(org, account.id, pushing ? { via, create } : undefined).then(
      (r) => {
        void refresh();
        stop.current = runRotation(r.ticket, (e: RotationEvent) => {
          switch (e.kind) {
            case 'ready':
              setPhase('running');
              break;
            case 'outcome':
              setPhase(e.outcome);
              break;
            case 'error':
              setGatewayError(e.message || e.code);
              setPhase('failed');
              break;
            case 'closed':
              setPhase((p) => (p === 'starting' || p === 'running' ? 'closed' : p));
              break;
          }
          void refresh();
          if (e.kind === 'outcome' || e.kind === 'closed') void qc.invalidateQueries({ queryKey: ['inventory', org] });
        });
      },
      (err: unknown) => {
        setError(err);
        setPhase('idle');
      },
    );
  };
  const busy = phase === 'starting' || phase === 'running';
  const items = rotations.data?.items ?? [];
  const open = items.some((r) => r.status === 'pending' || r.status === 'running' || r.status === 'uncertain');

  return (
    <section aria-label={t(key ? 'rotation.keyTitle' : 'rotation.title', { user: account.username })} className="form">
      <div className="full sec">
        <b>{t(key ? 'rotation.keyTitle' : 'rotation.title', { user: account.username })}</b>
      </div>
      {privileged.length > 0 && (
        <>
          <label className="f">
            <span>{t('rotation.via')}</span>
            <select value={via} disabled={busy} onChange={(e) => { setVia(e.target.value); }}>
              {self && <option value="">{t('rotation.viaSelf')}</option>}
              {privileged.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.username}
                </option>
              ))}
            </select>
          </label>
          {pushing && (
            <label className="check">
              <input type="checkbox" checked={create} disabled={busy} onChange={(e) => { setCreate(e.target.checked); }} />
              {t('rotation.create')}
            </label>
          )}
        </>
      )}
      <p className="full f">{t(pushing ? (key ? 'rotation.pushKeyExplain' : 'rotation.pushExplain') : key ? 'rotation.keyExplain' : 'rotation.explain')}</p>
      <div className="full actions">
        <button className="btn pri" type="button" disabled={busy || open} onClick={begin}>
          {t('rotation.start')}
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.close')}
        </button>
      </div>
      {phase !== 'idle' && (
        <p className={`full ${phase === 'succeeded' ? 'go' : phase === 'failed' ? 'kill' : phase === 'uncertain' ? 'hi' : 'd'}`} role="status">
          {phase === 'starting' && t('rotation.starting')}
          {phase === 'running' && t('rotation.running')}
          {phase === 'succeeded' && t(key ? 'rotation.keySucceeded' : 'rotation.succeeded')}
          {phase === 'failed' && t(key ? 'rotation.keyFailed' : 'rotation.failed')}
          {phase === 'uncertain' && t('rotation.uncertain')}
          {phase === 'closed' && t('rotation.closed')}
          {gatewayError && ` ${gatewayError}`}
        </p>
      )}
      {error !== null && (
        <div className="full">
          <ErrorLine error={error} />
        </div>
      )}
      <div className="full sec">
        <b>{t('rotation.history')}</b>
      </div>
      {rotations.isError && (
        <div className="full">
          <ErrorLine error={rotations.error} />
        </div>
      )}
      <table className="full">
        <thead>
          <tr>
            <th>{t('rotation.when')}</th>
            <th>{t('rotation.state')}</th>
            <th>{t('rotation.reason')}</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {items.length === 0 && (
            <tr>
              <td colSpan={4} className="empty">
                {t('rotation.none')}
              </td>
            </tr>
          )}
          {items.map((r) => (
            <tr key={r.id}>
              <td>{fmt.dateTime(r.created_at)}</td>
              <td className={r.status === 'succeeded' ? 'go' : r.status === 'failed' ? 'kill' : r.status === 'uncertain' ? 'hi' : ''}>
                {t(`rotation.status.${r.status}`)}
              </td>
              <td className="d">{r.reason ?? ''}</td>
              <td className="num">
                {r.status === 'uncertain' && (
                  <>
                    <button type="button" className="btn" disabled={resolve.isPending} onClick={() => { resolve.mutate({ id: r.id, password: 'new' }); }}>
                      {t('rotation.keepNew')}
                    </button>{' '}
                    <button type="button" className="btn" disabled={resolve.isPending} onClick={() => { resolve.mutate({ id: r.id, password: 'old' }); }}>
                      {t('rotation.keepOld')}
                    </button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {resolve.isError && (
        <div className="full">
          <ErrorLine error={resolve.error} />
        </div>
      )}
    </section>
  );
}
