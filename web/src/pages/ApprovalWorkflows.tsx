// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Info } from '../components/Info';
import { useMemo, useState } from 'react';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import { formatMinutes, useAccessWorkflow, useWorkflows } from '../lib/accessRequests';
import { useT } from '../lib/i18n';
import { useLabels } from '../lib/policyLabels';
import { useSession } from '../lib/session';
import { AccessNotifications } from './AccessNotifications';
import { flowLine } from '../lib/workflowFlow';
import { WorkflowDesigner } from './WorkflowDesigner';

/** The approval workflows of the organization (Access Workflow, premium). */
export function ApprovalWorkflowsPage() {
  const t = useT();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const module = useAccessWorkflow();
  const entitled = module?.entitled ?? false;
  const canWrite = permissions.has('access_requests:configure');
  const canMembers = permissions.has('members:read') || permissions.has('installation:users:read');
  const canGroups = permissions.has('groups:read') || permissions.has('installation:organizations:read');
  const workflows = useWorkflows(orgId, module !== undefined);
  const items = useMemo(() => workflows.data?.pages.flatMap((p) => p.items) ?? [], [workflows.data]);
  const accountIds = useMemo(() => [...new Set(items.flatMap((w) => w.targets.accounts ?? []))], [items]);
  const labels = useLabels(orgId, accountIds, canMembers, canGroups);
  // What is open belongs to the organization it was opened in: another
  // organization starts with nothing open, never with that draft.
  const [opened, setOpened] = useState<{ org: string; id: string } | null>(null);
  const editing = opened?.org === orgId ? opened.id : null;
  const setEditing = (id: string | null) => { setOpened(id === null ? null : { org: orgId, id }); };
  const editingWorkflow = editing && editing !== 'new' ? items.find((w) => w.id === editing) : undefined;
  const list = (ids: readonly string[] | undefined) => (ids ?? []).map(labels.label);
  const hours = (m: number) => formatMinutes(m, { d: t('areq.unit.d'), h: t('areq.unit.h'), min: t('areq.unit.min') });
  const editable = canWrite && entitled;

  if (!module) {
    return (
      <>
        <div className="head">
          <h1>{t('wf.title')}</h1>
        </div>
        <div className="pad">
          <p className="callout">{t('areq.notAvailable')}</p>
        </div>
      </>
    );
  }
  // The designer takes the page while a workflow is open.
  if (editing !== null && (editing === 'new' ? editable : editingWorkflow)) {
    return (
      <WorkflowDesigner
        key={`${orgId}:${editing}`}
        org={orgId}
        workflow={editingWorkflow}
        labels={labels}
        editable={editable}
        onDone={() => { setEditing(null); }}
      />
    );
  }
  return (
    <>
      <div className="head">
        <h1>{t('wf.title')}</h1>
        <span className="d">{t('wf.subtitle')}</span>
        <Info text={t('wf.rule')} />
        {editable && editing === null && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { setEditing('new'); }}>
              + {t('wf.new')}
            </button>
          </span>
        )}
      </div>
      {!entitled && (
        <div className="pad">
          <p className="callout">{t('wf.readOnly')}</p>
        </div>
      )}
      {workflows.isError && <ErrorLine error={workflows.error} />}
      {workflows.isPending ? (
        <Loading />
      ) : (
        <div className="wrap pad-top">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th>{t('wf.priority')}</th>
                <th>{t('wf.name')}</th>
                <th>{t('wf.who')}</th>
                <th>{t('wf.what')}</th>
                <th>{t('wf.stages')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    {t('wf.none')}
                  </td>
                </tr>
              )}
              {items.map((w) => (
                <tr key={w.id} className={`row${editing === w.id ? ' sel' : ''}`} onClick={() => { setEditing(w.id); }}>
                  <td>
                    <StatusLabel status={w.status} />
                  </td>
                  <td className="d">{w.priority}</td>
                  <td>
                    <button type="button" className="b link" onClick={(e) => { e.stopPropagation(); setEditing(w.id); }}>
                      {w.name}
                    </button>
                    {w.description && <div className="f">{w.description}</div>}
                  </td>
                  <td>{w.requesters.all ? t('wf.everyone') : [...list(w.requesters.users), ...list(w.requesters.groups).map((g) => `@${g}`)].join(', ')}</td>
                  <td>
                    <span className="tag">
                      {w.targets.all ? t('wf.everything') : [...list(w.targets.nodes).map((n) => `${n}/`), ...list(w.targets.assets), ...list(w.targets.accounts)].join(', ')}
                    </span>
                    <div className="f">
                      {w.actions.map((a) => t(`action.${a}`)).join(', ')} · {t('wf.upTo', { d: hours(w.max_duration_minutes) })}
                    </div>
                  </td>
                  <td className="d wf-path">
                    {flowLine(w.flow, t)}
                    <div className="f">
                      v{w.version}
                      {w.draft && ` · ${t('wfd.hasDraft')}`}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {workflows.hasNextPage && (
            <p className="pad">
              <button type="button" className="btn" disabled={workflows.isFetchingNextPage} onClick={() => void workflows.fetchNextPage()}>
                {t('areq.more')}
              </button>
            </p>
          )}
        </div>
      )}
      <AccessNotifications org={orgId} editable={editable} workflows={items} />
    </>
  );
}
