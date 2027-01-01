// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { Info } from '../components/Info';
import { Choice } from '../components/Panel';
import { ErrorLine, Loading } from '../components/ui';
import { ApiError } from '../lib/http';
import { useDateFormat, useT } from '../lib/i18n';
import {
  useMoveRecordings,
  useRecordingStorage,
  useSetRecordingStorage,
  useTestRecordingStorage,
  validBucket,
  validEndpoint,
  type RecordingBucketInput,
  type RecordingStorage,
} from '../lib/recordingStorage';
import { useSession } from '../lib/session';

/*
 * Where session recordings are stored (ADR-0166): the installation's own
 * storage or an S3 bucket, tried before it is chosen; then what is still
 * in another storage, moved on demand.
 */

const EMPTY: RecordingBucketInput = { endpoint: '', region: '', bucket: '', prefix: '', path_style: true, ca_pem: '', access_key: '' };
const FIELDS = ['endpoint', 'region', 'bucket', 'prefix', 'path_style', 'ca_pem', 'access_key'] as const;

function Form({ settings, editable }: { settings: RecordingStorage; editable: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const save = useSetRecordingStorage();
  const test = useTestRecordingStorage();
  const stored = settings.s3 ?? EMPTY;
  const [kind, setKind] = useState(settings.kind);
  const [b, setB] = useState(stored);
  const [secret, setSecret] = useState('');
  const [ownCA, setOwnCA] = useState(stored.ca_pem !== '');

  const set = (up: Partial<RecordingBucketInput>) => {
    setB({ ...b, ...up });
    test.reset();
    save.reset();
  };
  const endpoint = b.endpoint.trim().replace(/\/+$/, '');
  const bucket: RecordingBucketInput = {
    ...b,
    endpoint,
    region: b.region.trim(),
    bucket: b.bucket.trim(),
    prefix: b.prefix.trim().replace(/^\/+|\/+$/g, ''),
    access_key: b.access_key.trim(),
    // AWS wants the bucket in the host name.
    path_style: endpoint !== '' && b.path_style,
    ca_pem: ownCA ? b.ca_pem.trim() : '',
    ...(secret !== '' ? { secret_key: secret } : {}),
  };
  // The stored secret serves only the service and the key it was typed for.
  const kept = settings.s3 !== undefined && endpoint === stored.endpoint && bucket.access_key === stored.access_key;
  const endpointOk = validEndpoint(endpoint);
  const bucketOk = bucket.bucket === '' || validBucket(bucket.bucket);
  const valid = endpointOk && bucketOk && bucket.bucket !== '' && bucket.access_key !== '' && (secret !== '' || kept) && (!ownCA || bucket.ca_pem !== '');
  const changed =
    kind !== settings.kind ||
    (kind === 's3' && (secret !== '' || FIELDS.some((k) => bucket[k] !== stored[k])));
  const busy = save.isPending || test.isPending;
  const refused = save.error instanceof ApiError && save.error.code === 'STORAGE_REFUSED' ? (save.error.detail ?? '') : null;

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    test.reset();
    save.mutate(kind === 's3' ? { kind, s3: bucket } : { kind });
  };
  const text = (k: 'endpoint' | 'region' | 'bucket' | 'prefix' | 'access_key', label: string, max: number, placeholder = '', ok = true) => (
    <>
      <label htmlFor={`recs-${k}`} className="d">{label}</label>
      <input id={`recs-${k}`} className="box" value={b[k]} maxLength={max} disabled={!editable} placeholder={placeholder} spellCheck={false}
        aria-invalid={!ok} onChange={(e) => { set({ [k]: e.target.value }); }} />
    </>
  );

  return (
    <form aria-label={t('recs.title')} onSubmit={submit} autoComplete="off">
      <div className="sec">
        <b>{t('recs.title')}</b> <Info text={t('recs.info')} />
      </div>
      {!settings.enabled && <p className="callout bad" role="alert">{t('recs.disabled')}</p>}
      {settings.kind === 's3' && !settings.can_delete && <p className="callout" role="status">{t('recs.noDelete')}</p>}
      <div role="radiogroup" aria-label={t('recs.title')}>
        {(['installation', 's3'] as const).map((k) => (
          <Choice key={k} type="radio" group="recs-kind" name={t(`recs.kind.${k}`)} info={t(`recs.kind.${k}Info`)} checked={kind === k}
            disabled={!editable || !settings.enabled} onChange={() => { setKind(k); test.reset(); save.reset(); }} />
        ))}
      </div>
      {kind === 's3' && (
        <>
          <div className="recs-grid">
            <div className="field wide">
              {text('endpoint', t('recs.endpoint'), 512, 'https://s3.example.com', endpointOk)}
              {!endpointOk && <span className="bad">{t('recs.badEndpoint')}</span>}
            </div>
            <div className="field">
              {text('bucket', t('recs.bucket'), 63, '', bucketOk)}
              {!bucketOk && <span className="bad">{t('recs.badBucket')}</span>}
            </div>
            <div className="field">{text('region', t('recs.region'), 64, 'us-east-1')}</div>
            <div className="field">{text('access_key', t('recs.accessKey'), 256)}</div>
            <div className="field">
              <label htmlFor="recs-secret" className="d">{t('recs.secretKey')}</label>
              <input id="recs-secret" className="box" type="password" value={secret} maxLength={512} disabled={!editable} autoComplete="new-password"
                placeholder={kept ? t('recs.secretKept') : ''} onChange={(e) => { setSecret(e.target.value); test.reset(); save.reset(); }} />
              {settings.s3 && !kept && secret === '' && <span className="bad">{t('recs.secretAgain')}</span>}
            </div>
            <div className="field">{text('prefix', t('recs.prefix'), 256, 'bastion')}</div>
          </div>
          <div>
            {endpoint !== '' && (
              <Choice type="checkbox" name={t('recs.virtualHost')} info={t('recs.virtualHostInfo')} checked={!b.path_style} disabled={!editable}
                onChange={(e) => { set({ path_style: !e.target.checked }); }} />
            )}
            <Choice type="checkbox" name={t('recs.ca')} checked={ownCA} disabled={!editable} onChange={(e) => { setOwnCA(e.target.checked); test.reset(); save.reset(); }} />
          </div>
          {ownCA && (
            <div className="field">
              <label htmlFor="recs-ca" className="d">{t('recs.caPem')}</label>
              <textarea id="recs-ca" className="box" rows={5} spellCheck={false} maxLength={65536} disabled={!editable} value={b.ca_pem}
                placeholder="-----BEGIN CERTIFICATE-----" onChange={(e) => { set({ ca_pem: e.target.value }); }} />
            </div>
          )}
        </>
      )}
      {editable && (kind === 's3' || changed) && (
        <div className="install-save">
          {changed && (
            <button className="btn pri" type="submit" disabled={busy || (kind === 's3' && !valid)}>{t('common.save')}</button>
          )}
          {kind === 's3' && (
            <button className="btn" type="button" disabled={busy || !valid} onClick={() => { save.reset(); test.mutate(bucket); }}>{t('recs.test')}</button>
          )}
          {busy && kind === 's3' && <span className="d" role="status">{t('recs.testing')}</span>}
        </div>
      )}
      {!editable && <p className="f">{t('mail.readOnly')}</p>}
      {test.isError && <ErrorLine error={test.error} />}
      {test.data?.ok === true && <p className="callout go" role="status">{t(test.data.can_delete ? 'recs.testOk' : 'recs.noDelete')}</p>}
      {test.data?.ok === false && <p className="callout bad" role="alert">{t('recs.refused', { error: test.data.error ?? '' })}</p>}
      {refused !== null && <p className="callout bad" role="alert">{t('recs.refused', { error: refused })}</p>}
      {save.isError && refused === null && <ErrorLine error={save.error} />}
      {settings.updated_at && (
        <p className="f">{t('install.updated', { at: fmt.dateTime(settings.updated_at), by: settings.updated_by ?? '—' })}</p>
      )}
    </form>
  );
}

/** What is not in the chosen storage yet, and its move. */
function Elsewhere({ settings, editable }: { settings: RecordingStorage; editable: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const move = useMoveRecordings();
  const m = settings.move;
  const running = m.state === 'running';
  if (settings.elsewhere === 0 && settings.former_copies === 0 && m.state !== 'done' && !running) return null;
  return (
    <div className="recs-move" role="group" aria-label={t('recs.elsewhere')}>
      <div className="sec">
        <b>{t('recs.elsewhere')}</b> <Info text={t('recs.elsewhereInfo')} />
      </div>
      {running ? (
        <p role="status">{t('recs.moving', { moved: String(m.moved), left: String(settings.elsewhere) })}</p>
      ) : (
        <p>{String(settings.elsewhere)}{settings.elsewhere > 0 && <span className="d"> · {fmt.size(settings.elsewhere_bytes)}</span>}</p>
      )}
      {running && m.error && <p className="callout" role="status">{t('recs.waiting', { error: m.error })}</p>}
      {m.state === 'done' && m.moved > 0 && m.ended_at && (
        <p className="f">{t('recs.moved', { n: String(m.moved), at: fmt.dateTime(m.ended_at) })}</p>
      )}
      {m.state === 'failed' && (
        <p className="callout bad" role="alert">{t('recs.moveFailed', { n: String(m.failed), error: m.error ?? '' })}</p>
      )}
      {!running && settings.former_copies > 0 && <p className="callout" role="status">{t('recs.copies', { n: String(settings.former_copies) })}</p>}
      {editable && (running || settings.elsewhere > 0 || settings.former_copies > 0) && (
        <button className="btn" type="button" disabled={move.isPending || !settings.enabled} onClick={() => { move.mutate(!running); }}>
          {t(running ? 'recs.stop' : settings.elsewhere > 0 ? 'recs.move' : 'recs.retry')}
        </button>
      )}
      {move.isError && <ErrorLine error={move.error} />}
    </div>
  );
}

export function RecordingStorageSection() {
  const { permissions } = useSession();
  const q = useRecordingStorage();
  if (q.isPending) return <Loading />;
  if (q.isError) return <ErrorLine error={q.error} />;
  const editable = permissions.has('installation:system:write');
  return (
    <>
      {/* Remounted on each saved change, so the form starts from what is stored. */}
      <Form key={q.data.updated_at ?? ''} settings={q.data} editable={editable} />
      <Elsewhere settings={q.data} editable={editable} />
    </>
  );
}
