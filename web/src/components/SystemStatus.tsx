// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useState, type ReactNode } from 'react';
import { fetchSystemHealth, type SystemHealth } from '../api';
import { useT } from '../lib/i18n';

type State =
  | { kind: 'loading' }
  | { kind: 'error'; message: string }
  | { kind: 'loaded'; health: SystemHealth };

const STATUS_KEY = {
  ready: 'sys.ready',
  degraded: 'sys.degraded',
  not_ready: 'sys.notReady',
  draining: 'sys.draining',
} as const;
const STATUS_CLASS = { ready: 'go', degraded: 'hi', not_ready: 'bad', draining: 'hi' } as const;

/** The control plane's state; `after` follows its version (a newer release, ADR-0107). */
export function SystemStatus({ after }: { after?: ReactNode } = {}) {
  const t = useT();
  const [state, setState] = useState<State>({ kind: 'loading' });

  useEffect(() => {
    const ctrl = new AbortController();
    fetchSystemHealth(ctrl.signal)
      .then((health) => {
        setState({ kind: 'loaded', health });
      })
      .catch((err: unknown) => {
        if (ctrl.signal.aborted) return;
        setState({ kind: 'error', message: err instanceof Error ? err.message : 'unknown error' });
      });
    return () => {
      ctrl.abort();
    };
  }, []);

  if (state.kind === 'loading') {
    return (
      <p role="status" className="d">
        {t('sys.checking')}
      </p>
    );
  }
  if (state.kind === 'error') {
    return (
      <p role="alert" className="bad">
        {t('sys.unreachable', { reason: state.message })}
      </p>
    );
  }
  const { health } = state;
  const checks = Object.entries(health.checks).sort(([a], [b]) => a.localeCompare(b));
  return (
    <div>
      <p>
        <span className={STATUS_CLASS[health.status]}>● {t(STATUS_KEY[health.status])}</span>{' '}
        <span className="d">{t('sys.version', { v: health.version })}</span>
        {after}
      </p>
      {checks.length === 0 ? (
        <p className="d">{t('sys.noChecks')}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th scope="col">{t('sys.dependency')}</th>
              <th scope="col">{t('sys.state')}</th>
            </tr>
          </thead>
          <tbody>
            {checks.map(([name, value]) => (
              <tr key={name}>
                <td>{name}</td>
                <td className={value === 'ok' ? 'go' : 'bad'}>{value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
