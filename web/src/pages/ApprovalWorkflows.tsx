// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useState, type SyntheticEvent } from 'react';
import { ErrorLine, Loading, StatusLabel } from '../components/ui';
import {
  MAX_REQUEST_MINUTES,
  formatMinutes,
  useAccessWorkflow,
  useDeleteWorkflow,
  useSaveWorkflow,
  useWorkflows,
  type ApprovalStageInput,
  type ApprovalWorkflow,
  type ApprovalWorkflowInput,
} from '../lib/accessRequests';
import { useT } from '../lib/i18n';
import { ACTIONS, type PolicyAction } from '../lib/policies';
import { useLabels } from '../lib/policyLabels';
import { useSession } from '../lib/session';
import { AccessNotifications } from './AccessNotifications';
import { AccountSelect, Picker } from './Policies';

type Labels = ReturnType<typeof useLabels>;

const emptyStage = (name: string): ApprovalStageInput => ({ name, required: 1, approvers: { users: [], groups: [] } });

/** One stage: who approves, and how many of them. */
function StageEditor({
  i,
  stage,
  count,
  labels,
  onChange,
  onRemove,
  onMove,
}: {
  i: number;
  stage: ApprovalStageInput;
  count: number;
  labels: Labels;
  onChange: (s: ApprovalStageInput) => void;
  onRemove: () => void;
  onMove: (by: -1 | 1) => void;
}) {
  const t = useT();
  const users = stage.approvers.users ?? [];
  const groups = stage.approvers.groups ?? [];
  const id = `wf-stage-${String(i)}`;
  return (
    <fieldset className="part" aria-label={t('wf.stageN', { n: i + 1 })}>
      <div className="full sec">
        <b>{t('wf.stageN', { n: i + 1 })}</b>{' '}
        <button type="button" className="btn" disabled={i === 0} aria-label={t('wf.stageUp', { n: i + 1 })} onClick={() => { onMove(-1); }}>
          ↑
        </button>{' '}
        <button type="button" className="btn" disabled={i === count - 1} aria-label={t('wf.stageDown', { n: i + 1 })} onClick={() => { onMove(1); }}>
          ↓
        </button>{' '}
        <button type="button" className="btn" disabled={count === 1} aria-label={t('wf.stageRemove', { n: i + 1 })} onClick={onRemove}>
          ×
        </button>
      </div>
      <label htmlFor={`${id}-name`} className="d">
        {t('wf.stageName')}
      </label>
      <input id={`${id}-name`} className="box" required maxLength={128} value={stage.name} onChange={(e) => { onChange({ ...stage, name: e.target.value }); }} />
      <Picker id={`${id}-users`} label={t('wf.approverUsers')} options={labels.users} value={users} onChange={(v) => { onChange({ ...stage, approvers: { users: v, groups } }); }} labelOf={labels.label} />
      <Picker id={`${id}-groups`} label={t('wf.approverGroups')} options={labels.groups} value={groups} onChange={(v) => { onChange({ ...stage, approvers: { users, groups: v } }); }} labelOf={labels.label} />
      <label htmlFor={`${id}-required`} className="d">
        {t('wf.required')}
      </label>
      <span>
        <input
          id={`${id}-required`}
          className="box hm"
          type="number"
          min={1}
          max={10}
          required
          value={stage.required}
          onChange={(e) => { onChange({ ...stage, required: Math.max(1, Math.min(10, Number(e.target.value) || 1)) }); }}
        />{' '}
        <span className="f">{t('wf.requiredNote')}</span>
      </span>
      {users.length === 0 && groups.length === 0 && (
        <p className="full callout bad" role="alert">
          {t('wf.noApprover')}
        </p>
      )}
    </fieldset>
  );
}

/** A workflow as it stands, for who may read it but not change it. */
function WorkflowDetail({ workflow: w, labelOf, onClose }: { workflow: ApprovalWorkflow; labelOf: (id: string) => string; onClose: () => void }) {
  const t = useT();
  const parties = (users: readonly string[] | undefined, groups: readonly string[] | undefined) =>
    [...(users ?? []).map(labelOf), ...(groups ?? []).map((g) => `@${labelOf(g)}`)].join(', ');
  return (
    <section aria-label={w.name} className="form">
      <div className="full sec">
        <b>{w.name}</b> <StatusLabel status={w.status} />
      </div>
      {w.description && <p className="full f">{w.description}</p>}
      <span className="d">{t('wf.pendingHours')}</span>
      <span>{w.pending_hours}</span>
      <div className="full sec">
        <b>{t('wf.stages')}</b>
      </div>
      <ol className="full stages">
        {w.stages.map((s, i) => (
          <li key={i}>
            <b>{s.name}</b> <span className="f">{t('areq.stageNeeds', { n: s.required })}</span>
            <div>{parties(s.approvers.users, s.approvers.groups)}</div>
          </li>
        ))}
      </ol>
      <div className="full actions">
        <button className="btn" type="button" onClick={onClose}>
          {t('common.close')}
        </button>
      </div>
    </section>
  );
}

function WorkflowEditor({ org, workflow, labels, onDone }: { org: string; workflow: ApprovalWorkflow | undefined; labels: Labels; onDone: () => void }) {
  const t = useT();
  const save = useSaveWorkflow(org);
  const del = useDeleteWorkflow(org);
  const [name, setName] = useState(workflow?.name ?? '');
  const [description, setDescription] = useState(workflow?.description ?? '');
  const [active, setActive] = useState((workflow?.status ?? 'active') === 'active');
  const [priority, setPriority] = useState(String(workflow?.priority ?? 100));
  const [actions, setActions] = useState<PolicyAction[]>(workflow?.actions ?? ['connect']);
  const [maxHours, setMaxHours] = useState(String((workflow?.max_duration_minutes ?? 480) / 60));
  const [pendingHours, setPendingHours] = useState(String(workflow?.pending_hours ?? 72));
  const [allTargets, setAllTargets] = useState(workflow?.targets.all ?? false);
  const [nodes, setNodes] = useState<string[]>(workflow?.targets.nodes ?? []);
  const [assets, setAssets] = useState<string[]>(workflow?.targets.assets ?? []);
  const [accounts, setAccounts] = useState<string[]>(workflow?.targets.accounts ?? []);
  const [pendingAccount, setPendingAccount] = useState<string | undefined>();
  const [allRequesters, setAllRequesters] = useState(workflow?.requesters.all ?? true);
  const [users, setUsers] = useState<string[]>(workflow?.requesters.users ?? []);
  const [groups, setGroups] = useState<string[]>(workflow?.requesters.groups ?? []);
  const [stages, setStages] = useState<ApprovalStageInput[]>(workflow?.stages ?? [emptyStage(t('wf.stageDefault', { n: 1 }))]);
  const [confirming, setConfirming] = useState(false);
  const busy = save.isPending || del.isPending;
  const maxMinutes = Math.round(Number(maxHours) * 60);
  const maxOK = Number.isFinite(maxMinutes) && maxMinutes >= 15 && maxMinutes <= MAX_REQUEST_MINUTES;
  const noTarget = !allTargets && nodes.length + assets.length + accounts.length === 0;
  const noRequester = !allRequesters && users.length + groups.length === 0;
  const stagesOK = stages.every((s) => (s.approvers.users?.length ?? 0) + (s.approvers.groups?.length ?? 0) > 0);
  const ready = actions.length > 0 && maxOK && !noTarget && !noRequester && stagesOK;

  const setStage = (i: number, s: ApprovalStageInput) => { setStages((cur) => cur.map((x, j) => (j === i ? s : x))); };
  const moveStage = (i: number, by: -1 | 1) => {
    setStages((cur) => {
      const next = [...cur];
      const [s] = next.splice(i, 1);
      if (s) next.splice(i + by, 0, s);
      return next;
    });
  };
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!ready) return;
    del.reset();
    const body: ApprovalWorkflowInput = {
      name: name.trim(),
      description,
      status: active ? 'active' : 'disabled',
      priority: Math.max(0, Math.min(10000, Number(priority) || 0)),
      actions: ACTIONS.filter((a) => actions.includes(a)),
      max_duration_minutes: maxMinutes,
      pending_hours: Math.max(1, Math.min(720, Math.round(Number(pendingHours)) || 72)),
      targets: allTargets ? { all: true } : { nodes, assets, accounts },
      requesters: allRequesters ? { all: true } : { users, groups },
      stages: stages.map((s) => ({ ...s, name: s.name.trim() })),
    };
    save.mutate({ ...(workflow ? { id: workflow.id } : {}), body }, { onSuccess: onDone });
  };
  const destroy = () => {
    if (!workflow) return;
    save.reset();
    if (!confirming) {
      setConfirming(true);
      return;
    }
    del.mutate(workflow.id, { onSuccess: onDone });
  };
  const title = workflow ? t('wf.editTitle', { name: workflow.name }) : t('wf.new');

  return (
    <form onSubmit={submit} aria-label={title} className="form">
      <div className="full sec">
        <b>{title}</b>
      </div>
      <label htmlFor="wf-name" className="d">
        {t('wf.name')}
      </label>
      <input id="wf-name" className="box" required maxLength={128} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
      <label htmlFor="wf-desc" className="d">
        {t('wf.description')}
      </label>
      <input id="wf-desc" className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
      <span />
      <label className="check">
        <input type="checkbox" checked={active} onChange={(e) => { setActive(e.target.checked); }} />
        {t('wf.active')}
      </label>
      <label htmlFor="wf-priority" className="d">
        {t('wf.priority')}
      </label>
      <span>
        <input id="wf-priority" className="box hm" type="number" min={0} max={10000} required value={priority} onChange={(e) => { setPriority(e.target.value); }} />{' '}
        <span className="f">{t('wf.priorityNote')}</span>
      </span>

      <div className="full sec">
        <b>{t('wf.what')}</b>
      </div>
      <span />
      <label className="check">
        <input type="checkbox" checked={allTargets} onChange={(e) => { setAllTargets(e.target.checked); }} />
        {t('wf.allAccounts')}
      </label>
      {!allTargets && (
        <>
          <Picker id="wf-nodes" label={t('policies.nodes')} options={labels.nodes} value={nodes} onChange={setNodes} labelOf={labels.label} />
          <Picker id="wf-assets" label={t('policies.assets')} options={labels.assets} value={assets} onChange={setAssets} labelOf={labels.label} />
          <span className="d">{t('policies.accounts')}</span>
          <div className="picks">
            {accounts.map((v) => (
              <button
                key={v}
                type="button"
                className="tag pick"
                aria-label={t('policies.remove', { item: labels.label(v) })}
                onClick={() => { setAccounts((a) => a.filter((x) => x !== v)); }}
              >
                {labels.label(v)} ×
              </button>
            ))}
          </div>
          <AccountSelect org={org} idPrefix="wf-acc" assets={labels.assets} onPick={(a) => { setPendingAccount(a?.id); }} pickLabel={t('policies.accountOn')} />
          <span />
          <span>
            <button
              className="btn"
              type="button"
              disabled={!pendingAccount || accounts.includes(pendingAccount) || accounts.length >= 200}
              onClick={() => { if (pendingAccount) setAccounts((a) => [...a, pendingAccount]); }}
            >
              + {t('policies.addAccount')}
            </button>
          </span>
          {noTarget && (
            <p className="full callout bad" role="alert">
              {t('wf.noTarget')}
            </p>
          )}
        </>
      )}
      <span className="d" id="wf-actions">
        {t('wf.actions')}
      </span>
      <span className="checks" role="group" aria-labelledby="wf-actions">
        {ACTIONS.map((a) => (
          <label key={a} className="check">
            <input type="checkbox" checked={actions.includes(a)} onChange={(e) => { setActions((cur) => (e.target.checked ? [...cur, a] : cur.filter((x) => x !== a))); }} />
            {t(`action.${a}`)}
          </label>
        ))}
      </span>
      <label htmlFor="wf-max" className="d">
        {t('wf.maxDuration')}
      </label>
      <span>
        <input id="wf-max" className="box hm" type="number" min={0.25} max={744} step="any" required value={maxHours} onChange={(e) => { setMaxHours(e.target.value); }} />{' '}
        <span className="f">{t('wf.maxDurationNote')}</span>
      </span>
      <label htmlFor="wf-pending" className="d">
        {t('wf.pendingHours')}
      </label>
      <span>
        <input id="wf-pending" className="box hm" type="number" min={1} max={720} required value={pendingHours} onChange={(e) => { setPendingHours(e.target.value); }} />{' '}
        <span className="f">{t('wf.pendingHoursNote')}</span>
      </span>

      <div className="full sec">
        <b>{t('wf.who')}</b>
      </div>
      <span />
      <label className="check">
        <input type="checkbox" checked={allRequesters} onChange={(e) => { setAllRequesters(e.target.checked); }} />
        {t('wf.allMembers')}
      </label>
      {!allRequesters && (
        <>
          <Picker id="wf-users" label={t('policies.users')} options={labels.users} value={users} onChange={setUsers} labelOf={labels.label} />
          <Picker id="wf-groups" label={t('policies.groups')} options={labels.groups} value={groups} onChange={setGroups} labelOf={labels.label} />
          {noRequester && (
            <p className="full callout bad" role="alert">
              {t('wf.noRequester')}
            </p>
          )}
        </>
      )}

      {stages.map((s, i) => (
        <StageEditor
          key={i}
          i={i}
          stage={s}
          count={stages.length}
          labels={labels}
          onChange={(x) => { setStage(i, x); }}
          onRemove={() => { setStages((cur) => cur.filter((_, j) => j !== i)); }}
          onMove={(by) => { moveStage(i, by); }}
        />
      ))}
      {stages.length < 5 && (
        <div className="full">
          <button type="button" className="btn" onClick={() => { setStages((cur) => [...cur, emptyStage(t('wf.stageDefault', { n: cur.length + 1 }))]); }}>
            + {t('wf.addStage')}
          </button>
        </div>
      )}
      <p className="full f">{t('wf.selfNote')}</p>

      {save.isError && (
        <div className="full">
          <ErrorLine error={save.error} />
        </div>
      )}
      {del.isError && (
        <div className="full">
          <ErrorLine error={del.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={busy || !ready}>
          {workflow ? t('wf.save') : t('common.create')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
        {workflow && (
          <button className="btn kill" type="button" disabled={busy} onClick={destroy}>
            {confirming ? t('wf.deleteConfirm') : t('wf.delete')}
          </button>
        )}
      </div>
    </form>
  );
}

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
  return (
    <>
      <div className="head">
        <h1>{t('wf.title')}</h1>
        <span className="d">{t('wf.subtitle')}</span>
        {editable && editing === null && (
          <span className="r">
            <button className="btn pri" type="button" onClick={() => { setEditing('new'); }}>
              + {t('wf.new')}
            </button>
          </span>
        )}
      </div>
      <div className="pad">
        <p className="callout">{entitled ? t('wf.rule') : t('wf.readOnly')}</p>
      </div>
      {editable && editing !== null && (editing === 'new' || editingWorkflow) && (
        <div className="pn">
          <WorkflowEditor key={`${orgId}:${editing}`} org={orgId} workflow={editingWorkflow} labels={labels} onDone={() => { setEditing(null); }} />
        </div>
      )}
      {!editable && editingWorkflow && (
        <div className="pn">
          <WorkflowDetail workflow={editingWorkflow} labelOf={labels.label} onClose={() => { setEditing(null); }} />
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
                  <td className="d">{w.stages.map((s) => `${s.name} (${String(s.required)})`).join(' → ')}</td>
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
