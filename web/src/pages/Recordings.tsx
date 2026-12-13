// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { lazy, Suspense, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import { Player } from '../components/Player';
import { ErrorLine, Loading } from '../components/ui';
import { ApiError } from '../lib/http';
import { size, useConnection } from '../lib/connections';
import { useDateFormat, useT } from '../lib/i18n';
import { CastError, CastTooLargeError, MAX_CELLS, useCast, useRecordings, type Recording } from '../lib/recordings';
import { useSession } from '../lib/session';
import { TERMINAL_THEMES } from '../lib/themes';

// Guacamole's player is loaded with the first desktop recording.
const DesktopPlayer = lazy(() => import('../components/DesktopPlayer').then((m) => ({ default: m.DesktopPlayer })));

function Replay({ org, conn, rec, label, start }: { org: string; conn: string; rec: Recording; label: string; start?: number | undefined }) {
  const t = useT();
  const { session } = useSession();
  const cast = useCast(org, conn, rec.channel);
  const theme = TERMINAL_THEMES.find((th) => th.id === session.preferences.terminal_theme) ?? TERMINAL_THEMES[0];
  if (cast.isPending) return <Loading />;
  if (cast.isError) {
    if (cast.error instanceof CastTooLargeError) {
      return (
        <p role="alert" className="callout bad">
          {t('rec.tooLarge', { n: MAX_CELLS })}
        </p>
      );
    }
    if (cast.error instanceof CastError) {
      return (
        <p role="alert" className="callout bad">
          {t('rec.damaged')}
        </p>
      );
    }
    // A refused (corrupt) recording stays refused; anything else, such as
    // storage being down, can be fetched again, on an explicit click only.
    const final = cast.error instanceof ApiError && cast.error.code === 'RECORDING_CORRUPT';
    return (
      <>
        <ErrorLine error={cast.error} />
        {!final && (
          <button type="button" className="btn" disabled={cast.isFetching} onClick={() => { void cast.refetch(); }}>
            {t('rec.retry')}
          </button>
        )}
      </>
    );
  }
  if (cast.data.kind === 'guacamole') {
    return (
      <Suspense fallback={<Loading />}>
        <DesktopPlayer key={rec.id} cast={cast.data} label={label} />
      </Suspense>
    );
  }
  if (!theme) return null;
  return (
    <>
      {cast.data.command && (
        <p className="d">
          {t('rec.command')} <span className="hi">{cast.data.command}</span>
        </p>
      )}
      <Player key={rec.id} cast={cast.data} theme={theme} label={label} start={start} />
    </>
  );
}

/** The recordings of one connection and their replay (EP-SSH-04). */
export function RecordingsPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { connectionId = '' } = useParams();
  const { org } = useSession();
  const orgId = org?.id ?? '';
  const conn = useConnection(orgId, connectionId);
  const recs = useRecordings(orgId, connectionId);
  // A search hit opens a channel at a moment (ADR-0122): the click on
  // "replay from here" is the auditor's explicit ask.
  const [params] = useSearchParams();
  const asked = Number(params.get('channel'));
  const at = Number(params.get('at'));
  const [chosen, setChosenState] = useState<number | null>(Number.isInteger(asked) && asked > 0 ? asked : null);
  const [start, setStart] = useState<number | undefined>(Number.isFinite(at) && at > 0 ? at : undefined);
  const setChosen = (n: number) => {
    setChosenState(n);
    setStart(undefined);
  };
  const items = recs.data?.items ?? [];
  // Nothing is fetched until the auditor asks: every replay is audited.
  const current = items.find((r) => r.channel === chosen && r.status === 'stored');
  const c = conn.data;
  const target = c ? `${c.account_username}@${c.asset_name}` : '';

  return (
    <>
      <div className="head">
        <h1>{t('rec.title')}</h1>
        <span className="d">
          {c ? t('rec.subtitle', { user: c.username, target, at: fmt.dateTime(c.started_at ?? c.authorized_at) }) : ''}
        </span>
      </div>
      <p className="pad">
        <Link to="/admin/sessions">← {t('rec.back')}</Link>
      </p>
      {conn.isError && <ErrorLine error={conn.error} />}
      {recs.isError && <ErrorLine error={recs.error} />}
      {recs.isPending ? (
        <Loading />
      ) : items.length === 0 ? (
        <p className="d pad">{t('rec.none')}</p>
      ) : (
        <>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('rec.channel')}</th>
                  <th>{t('conn.status')}</th>
                  <th>{t('conn.started')}</th>
                  <th>{t('rec.ended')}</th>
                  <th className="num">{t('rec.size')}</th>
                  <th className="num" />
                </tr>
              </thead>
              <tbody>
                {items.map((r) => (
                  <tr key={r.id} className={current?.id === r.id ? 'sel' : undefined}>
                    <td>#{r.channel}</td>
                    <td>
                      {r.status === 'stored' ? (
                        <span className="st st-go">{t('rec.stored')}</span>
                      ) : r.status === 'purged' ? (
                        <span className="st st-off" title={t('rec.purgedHint', { at: r.purged_at ? fmt.stamp(r.purged_at) : '' })}>
                          {t('rec.purged')}
                        </span>
                      ) : (
                        <span className="st st-red" title={t('rec.failedHint')}>
                          {t('rec.failed')}
                        </span>
                      )}
                    </td>
                    <td className="d">{fmt.dateTime(r.started_at)}</td>
                    <td className="d">{fmt.dateTime(r.ended_at)}</td>
                    <td className="d num">{size(r.size_bytes)}</td>
                    <td className="num">
                      {r.status === 'stored' && (
                        <button
                          type="button"
                          className="btn"
                          aria-pressed={current?.id === r.id}
                          aria-label={t('rec.replayChannel', { n: r.channel })}
                          onClick={() => { setChosen(r.channel); }}
                        >
                          {t('rec.replay')}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {current && (
            <div className="pad">
              <Replay
                key={current.id}
                org={orgId}
                conn={connectionId}
                rec={current}
                start={start}
                label={t('rec.screen', { n: current.channel, target })}
              />
            </div>
          )}
        </>
      )}
      <div className="keys">
        <span>{t('rec.audited')}</span>
      </div>
    </>
  );
}
