// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, ApiError } from '../lib/http';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import type { Account, Asset } from '../lib/inventory';
import { CERTIFICATE_PROTOCOLS, caFileName, serverSetup, type CertificateProtocol, type ClientCA } from '../lib/clientca';
import { CopyButton, DeleteButton, ErrorLine, Loading } from './ui';

const key = (org: string, asset: string) => ['inventory', org, 'asset', asset, 'client-ca'];

function useClientCA(org: string, asset: string) {
  return useQuery({
    queryKey: key(org, asset),
    // A missing authority is a state, not an error.
    queryFn: ({ signal }) =>
      api<ClientCA>('GET', `/orgs/${org}/assets/${asset}/client-ca`, undefined, signal).catch((e: unknown) => {
        if (e instanceof ApiError && e.status === 404) return null;
        throw e;
      }),
    retry: (n, e) => !(e instanceof ApiError && (e.status === 403 || e.status === 503)) && n < 2,
  });
}

function save(name: string, text: string) {
  if (typeof URL.createObjectURL !== 'function') return;
  const url = URL.createObjectURL(new Blob([text], { type: 'application/x-pem-file' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const TITLES: Record<CertificateProtocol, Key> = {
  postgresql: 'clientCA.postgresql',
  mysql: 'clientCA.mysql',
  mongodb: 'clientCA.mongodb',
  redis: 'clientCA.redis',
};

/**
 * Mutual TLS to a database (ADR-0090, ADR-0091): its own authority in
 * OpenBao, set up in one click, and what to set on the server.
 */
export function ClientCAPanel({ org, asset, accounts, canWrite }: { org: string; asset: Asset; accounts: Account[] | undefined; canWrite: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const qc = useQueryClient();
  const ca = useClientCA(org, asset.id);
  const setUp = useMutation({
    mutationFn: () => api<ClientCA>('POST', `/orgs/${org}/assets/${asset.id}/client-ca`),
    onSuccess: (got) => { qc.setQueryData(key(org, asset.id), { ...got, created: undefined }); },
  });
  const remove = useMutation({
    mutationFn: () => api<undefined>('DELETE', `/orgs/${org}/assets/${asset.id}/client-ca`),
    onSuccess: () => { qc.setQueryData(key(org, asset.id), null); },
  });
  const file = caFileName(asset.name);
  const users = (accounts ?? []).filter((a) => a.credential_type === 'certificate').map((a) => a.username);
  const protocols = CERTIFICATE_PROTOCOLS.filter((p) => asset.protocols.some((ap) => ap.name === p));
  const unavailable = ca.error instanceof ApiError && ca.error.status === 503;

  return (
    <section className="pn span2" aria-labelledby="client-ca-title">
      <div className="sec">
        <b id="client-ca-title">{t('clientCA.title')}</b>
      </div>
      <p className="f">{t('clientCA.help')}</p>
      {ca.isPending && <Loading />}
      {unavailable && <p className="d">{t('clientCA.unavailable')}</p>}
      {ca.isError && !unavailable && <ErrorLine error={ca.error} />}
      {ca.data === null && (
        <p>
          {t('clientCA.none')}{' '}
          {canWrite && (
            <button type="button" className="btn pri" disabled={setUp.isPending} onClick={() => { setUp.mutate(); }}>
              {t('clientCA.setUp')}
            </button>
          )}
        </p>
      )}
      {setUp.isError && <ErrorLine error={setUp.error} />}
      {ca.data && (
        <>
          <div className="kv">
            <span>{t('clientCA.fingerprint')}</span>
            <code className="fp">{ca.data.sha256}</code>
            <span>{t('clientCA.until')}</span>
            <span>{fmt.dateTime(ca.data.not_after)}</span>
            <span />
            <span className="actions">
              <button type="button" className="btn" onClick={() => { save(file, ca.data?.certificate ?? ''); }}>
                {t('clientCA.download')}
              </button>
              {canWrite && (
                <DeleteButton
                  label={t('clientCA.remove')}
                  confirm={t('clientCA.removeConfirm')}
                  busy={remove.isPending}
                  onDelete={() => { remove.mutate(); }}
                />
              )}
            </span>
          </div>
          {remove.isError && <ErrorLine error={remove.error} />}
          <p className="f">{t('clientCA.steps', { file })}</p>
          {users.length === 0 && <p className="f">{t('clientCA.noAccounts')}</p>}
          {protocols.map((p) => (
            <div key={p}>
              <div className="sec">
                <b>{t(TITLES[p])}</b> <CopyButton text={serverSetup(p, file, org, users)} label={t('clientCA.copy', { engine: t(TITLES[p]) })} />
              </div>
              <pre className="box" aria-label={t(TITLES[p])}>
                {serverSetup(p, file, org, users)}
              </pre>
            </div>
          ))}
          <p className="f">{t('clientCA.gateway')}</p>
        </>
      )}
    </section>
  );
}
