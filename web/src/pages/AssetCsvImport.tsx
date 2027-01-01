// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type ChangeEvent } from 'react';
import { Link } from 'react-router';
import { ErrorLine } from '../components/ui';
import { downloadFile } from '../lib/download';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { ASSET_CSV_MODEL, MAX_CSV_BYTES, countActions, useImportAssetsCSV, type AssetCSVImportResult, type AssetCSVRow } from '../lib/assetCsv';

function codeKey(code: string): Key {
  const known: Record<string, Key> = {
    INVALID_NAME: 'csv.err.name',
    INVALID_ADDRESS: 'csv.err.address',
    UNKNOWN_PLATFORM: 'csv.err.platform',
    INVALID_PROTOCOLS: 'csv.err.protocols',
    INVALID_NODE: 'csv.err.node',
    UNKNOWN_ZONE: 'csv.err.zone',
    INVALID_TAGS: 'csv.err.tags',
    INVALID_DESCRIPTION: 'csv.err.description',
    INVALID_STATUS: 'csv.err.status',
    DUPLICATE_NAME: 'csv.err.duplicate',
    ZONE_NOT_ALLOWED: 'csv.err.zoneJump',
    STATUS_NOT_ALLOWED: 'csv.err.statusRight',
    EDITION_REQUIRED: 'hv.res.edition',
    ASSET_NAME_TAKEN: 'hv.res.nameTaken',
    ASSET_LIMIT_REACHED: 'hv.res.limit',
    NOT_TRIED: 'hv.res.notTried',
    VALIDATION_FAILED: 'hv.res.invalid',
    NOT_FOUND: 'hv.res.notFound',
  };
  return known[code] ?? 'common.error';
}

const actionKey: Record<AssetCSVRow['action'], Key> = {
  create: 'csv.act.create',
  update: 'csv.act.update',
  unchanged: 'csv.act.unchanged',
  skip: 'csv.act.skip',
  fail: 'csv.act.fail',
};

/**
 * Imports assets from a CSV file (ADR-0131): the file is read by the
 * bastion without changing anything first, each row says what the import
 * will do, then the import is confirmed.
 */
export function AssetCsvImport({ org, onClose }: { org: string; onClose: () => void }) {
  const t = useT();
  const run = useImportAssetsCSV(org);
  const [csv, setCsv] = useState('');
  const [fileName, setFileName] = useState('');
  const [tooBig, setTooBig] = useState(false);
  const [update, setUpdate] = useState(false);
  const [result, setResult] = useState<AssetCSVImportResult | null>(null);

  const read = (text: string, updateExisting: boolean) => {
    setResult(null);
    run.mutate({ csv: text, dry_run: true, update_existing: updateExisting }, { onSuccess: setResult });
  };
  const pick = (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    setResult(null);
    run.reset();
    if (!f) return;
    setFileName(f.name);
    setTooBig(f.size > MAX_CSV_BYTES);
    if (f.size > MAX_CSV_BYTES) return;
    void f.text().then((text) => {
      setCsv(text);
      read(text, update);
    });
  };
  const doImport = () => {
    run.mutate({ csv, dry_run: false, update_existing: update }, { onSuccess: setResult });
  };
  const counts = countActions(result?.rows ?? []);
  const todo = counts.create + counts.update;
  const done = result !== null && !result.dry_run;

  return (
    <div className="pn" aria-label={t('csv.title')}>
      <div className="form">
        <div className="full sec">
          <b>{t('csv.title')}</b>
          <span className="r">
            <button className="btn" type="button" onClick={onClose}>
              {t('common.close')}
            </button>
          </span>
        </div>
        <details className="full">
          <summary aria-label={t('csv.info')}>ⓘ</summary>
          <p className="f">{t('csv.columns')}</p>
          <p className="f">{t('csv.updateNote')}</p>
        </details>
        <label htmlFor="csv-file" className="d">
          {t('csv.file')}
        </label>
        <span>
          <input id="csv-file" className="box" type="file" accept=".csv,text/csv" onChange={pick} />{' '}
          <button
            className="btn"
            type="button"
            onClick={() => {
              downloadFile(new Blob([ASSET_CSV_MODEL], { type: 'text/csv' }), 'bastionos-assets-model.csv');
            }}
          >
            {t('csv.model')}
          </button>
        </span>
        <span className="d">{t('csv.existing')}</span>
        <label>
          <input
            type="checkbox"
            checked={update}
            onChange={(e) => {
              setUpdate(e.target.checked);
              if (csv) read(csv, e.target.checked);
            }}
          />{' '}
          {t('csv.update')}
        </label>
        {tooBig && (
          <p className="full callout bad" role="alert">
            {t('csv.tooBig', { name: fileName })}
          </p>
        )}
        {run.isError && (
          <div className="full">
            <ErrorLine error={run.error} />
          </div>
        )}
      </div>

      {result && (
        <>
          <div className="pad actions">
            <span className="d">
              {t(done ? 'csv.summaryDone' : 'csv.summary', {
                create: counts.create,
                update: counts.update,
                unchanged: counts.unchanged,
                skip: counts.skip,
                fail: counts.fail,
              })}
            </span>
            {!done && (
              <button className="btn pri" type="button" disabled={run.isPending || todo === 0} onClick={doImport}>
                {run.isPending ? t('csv.importing') : t('csv.import', { n: todo })}
              </button>
            )}
          </div>
          {result.new_nodes.length > 0 && (
            <p className="pad f">
              {t(done ? 'csv.nodesCreated' : 'csv.nodesToCreate', {
                nodes: result.new_nodes.join(', '),
              })}
            </p>
          )}
          {done && (
            <p className="pad callout" role="status">
              {t('csv.done')}
            </p>
          )}
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('csv.line')}</th>
                  <th>{t('assets.name')}</th>
                  <th>{t('csv.action')}</th>
                  <th>{t('csv.detail')}</th>
                </tr>
              </thead>
              <tbody>
                {result.rows.map((r) => (
                  <tr key={r.line}>
                    <td className="d">{r.line}</td>
                    <td>{r.asset_id ? <Link to={`/admin/assets/${r.asset_id}`}>{r.name}</Link> : r.name}</td>
                    <td className={r.action === 'fail' ? 'bad' : undefined}>{t(actionKey[r.action])}</td>
                    <td className="d">{r.code ? t(codeKey(r.code)) : (r.fields ?? []).join(', ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
