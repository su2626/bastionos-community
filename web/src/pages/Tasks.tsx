// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { ErrorLine, Loading } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import { everyText, taskHintKey, taskNameKey, taskState, useBackgroundTasks, type BackgroundTask, type TaskState } from '../lib/tasks';

const TONE: Record<TaskState, string> = { ok: 'go', failed: 'bad', late: 'bad', never: 'd' };

function Duration({ x }: { x: BackgroundTask }) {
  const t = useT();
  if (!x.last_started_at || !x.last_ended_at) return null;
  const ms = Math.max(0, Date.parse(x.last_ended_at) - Date.parse(x.last_started_at));
  return <span className="d">{ms < 1000 ? t('tasks.ms', { n: ms }) : t('tasks.s', { n: Math.round(ms / 100) / 10 })}</span>;
}

/** The background tasks of the installation and their last run (ADR-0128). */
export function TasksPage() {
  const t = useT();
  const fmt = useDateFormat();
  const q = useBackgroundTasks();
  return (
    <>
      <div className="head">
        <h1>{t('tasks.title')}</h1>
        <span className="d">{t('tasks.subtitle')}</span>
      </div>
      <div className="pad">
        {q.isPending ? (
          <Loading />
        ) : q.isError ? (
          <ErrorLine error={q.error} />
        ) : (
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('tasks.task')}</th>
                  <th>{t('tasks.every')}</th>
                  <th>{t('tasks.state')}</th>
                  <th>{t('tasks.last')}</th>
                  <th>{t('tasks.count')}</th>
                  <th>{t('tasks.runs')}</th>
                  <th>{t('tasks.lastError')}</th>
                </tr>
              </thead>
              <tbody>
                {q.data.items.map((x) => {
                  const st = taskState(x);
                  return (
                    <tr key={x.name}>
                      <td>
                        <span className="b">{t(taskNameKey(x.name))}</span>
                        <br />
                        <span className="d">{t(taskHintKey(x.name))}</span>
                      </td>
                      <td>{everyText(x.every_seconds, t)}</td>
                      <td>
                        <span className={TONE[st]}>{t(`tasks.state.${st}`)}</span>
                      </td>
                      <td>
                        {x.last_ended_at ? (
                          <>
                            {fmt.dateTime(x.last_ended_at)} <Duration x={x} />
                          </>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td>{x.last_count !== undefined ? fmt.number(x.last_count) : '—'}</td>
                      <td>
                        {fmt.number(x.runs)}
                        {x.failures > 0 && <span className="bad"> · {t('tasks.failures', { n: fmt.number(x.failures) })}</span>}
                      </td>
                      <td>
                        {x.last_error ? (
                          <>
                            <span className="mono">{x.last_error}</span>
                            {x.last_failure_at && <span className="d"> · {fmt.dateTime(x.last_failure_at)}</span>}
                          </>
                        ) : (
                          '—'
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        <p className="f pad-top">{t('tasks.note')}</p>
      </div>
    </>
  );
}
