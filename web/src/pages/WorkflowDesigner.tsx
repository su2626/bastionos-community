// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMemo, useState, type ReactNode } from 'react';
import { Info } from '../components/Info';
import { ErrorLine } from '../components/ui';
import { AccountCombo } from '../components/ZoneCombo';
import {
  MAX_REQUEST_MINUTES,
  useDeleteWorkflow,
  useSaveWorkflow,
  useSimulateWorkflow,
  useWorkflowDraft,
  useWorkflowVersions,
  type ApprovalWorkflow,
  type ApprovalWorkflowInput,
  type ApprovalWorkflowSimulationResult,
} from '../lib/accessRequests';
import { useNotificationChannels } from '../lib/accessNotifications';
import type { Key } from '../lib/messages';
import { useDateFormat, useT } from '../lib/i18n';
import { ACTIONS, useAccountsById, type PolicyAction } from '../lib/policies';
import type { useLabels } from '../lib/policyLabels';
import {
  addBranch,
  connect,
  flowOfStages,
  insert,
  layout,
  links,
  problems,
  reaches,
  remove,
  removeBranch,
  update,
  type Flow,
  type FlowNode,
  type Link,
  type Port,
  type Rule,
} from '../lib/workflowFlow';
import { AccountSelect, Picker } from './Policies';

/*
 * The workflow designer (premium ADR-0012): the settings of a workflow
 * and its flow drawn top-down, approvals, conditions, copies and ends,
 * with a panel for the selected node, a dry run that lights the path a
 * request would take, and the published versions. Edits stay local until
 * saved as a draft or published.
 */

type Labels = ReturnType<typeof useLabels>;
type Tab = 'node' | 'settings' | 'try' | 'versions';

// Canvas geometry, in pixels.
const W = 216;
const H = 62;
const COL = 252;
const ROW = 108;
const PAD = 28;

interface Settings {
  name: string;
  description: string;
  active: boolean;
  priority: string;
  actions: PolicyAction[];
  maxHours: string;
  pendingHours: string;
  allTargets: boolean;
  nodes: string[];
  assets: string[];
  accounts: string[];
  allRequesters: boolean;
  users: string[];
  groups: string[];
}

type Definition = Pick<ApprovalWorkflow, 'name' | 'targets' | 'requesters' | 'max_duration_minutes' | 'flow'> &
  Partial<Pick<ApprovalWorkflow, 'description' | 'status' | 'priority' | 'actions' | 'pending_hours'>>;

function settingsOf(d: Definition | undefined): Settings {
  return {
    name: d?.name ?? '',
    description: d?.description ?? '',
    active: (d?.status ?? 'active') === 'active',
    priority: String(d?.priority ?? 100),
    actions: d?.actions ?? ['connect'],
    maxHours: String((d?.max_duration_minutes ?? 480) / 60),
    pendingHours: String(d?.pending_hours ?? 72),
    allTargets: d?.targets.all ?? false,
    nodes: d?.targets.nodes ?? [],
    assets: d?.targets.assets ?? [],
    accounts: d?.targets.accounts ?? [],
    allRequesters: d?.requesters.all ?? true,
    users: d?.requesters.users ?? [],
    groups: d?.requesters.groups ?? [],
  };
}

function bodyOf(s: Settings, flow: Flow): ApprovalWorkflowInput {
  return {
    name: s.name.trim(),
    description: s.description,
    status: s.active ? 'active' : 'disabled',
    priority: Math.max(0, Math.min(10000, Number(s.priority) || 0)),
    actions: ACTIONS.filter((a) => s.actions.includes(a)),
    max_duration_minutes: Math.round(Number(s.maxHours) * 60),
    pending_hours: Math.max(1, Math.min(720, Math.round(Number(s.pendingHours)) || 72)),
    targets: s.allTargets ? { all: true } : { nodes: s.nodes, assets: s.assets, accounts: s.accounts },
    requesters: s.allRequesters ? { all: true } : { users: s.users, groups: s.groups },
    flow,
  };
}

/** What a node says under its name on the canvas. */
function useSummary(labels: Labels, channelName: (id: string) => string) {
  const t = useT();
  const parties = (p: { users?: string[]; groups?: string[] } | undefined) =>
    [...(p?.users ?? []).map(labels.label), ...(p?.groups ?? []).map((g) => `@${labels.label(g)}`)].join(', ');
  return (n: FlowNode): string => {
    switch (n.kind) {
      case 'approval': {
        const who = parties(n.approvers) || t('wfd.nobody');
        const esc = (n.escalate_after_hours ?? 0) > 0 ? ` · ${t('wfd.escalatesAfter', { h: n.escalate_after_hours ?? 0 })}` : '';
        return `${who} · ${t('wfd.needs', { n: n.required ?? 1 })}${esc}`;
      }
      case 'notify':
        return (n.channels ?? []).map(channelName).join(', ') || t('wfd.noChannel');
      case 'condition':
        return t('wfd.branchesN', { n: (n.branches ?? []).length });
      case 'grant':
        return t('wfd.grantNote');
      case 'deny':
        return n.message || t('wfd.denyNote');
    }
  };
}

const KIND_MARK: Record<FlowNode['kind'], string> = { approval: 'APR', condition: 'SI', notify: 'CC', grant: 'OK', deny: 'NON' };
/** The one line of help of each kind of node, behind its « i ». */
const NOTE: Record<FlowNode['kind'], (t: ReturnType<typeof useT>) => string> = {
  approval: (t) => t('wf.selfNote'),
  condition: (t) => t('wfd.conditionNote'),
  notify: (t) => t('wfd.notifyNote'),
  grant: (t) => t('wfd.grantHelp'),
  deny: (t) => t('wfd.denyHelp'),
};

/** The canvas: start, nodes and links, top-down. */
function Canvas({
  flow,
  selected,
  lit,
  editable,
  summary,
  onSelect,
  onInsert,
}: {
  flow: Flow;
  selected: string | null;
  lit: ReadonlySet<string>;
  editable: boolean;
  summary: (n: FlowNode) => string;
  onSelect: (id: string | null) => void;
  onInsert: (at: Link, kind: 'approval' | 'notify' | 'condition') => void;
}) {
  const t = useT();
  const [menu, setMenu] = useState<number | null>(null);
  const { places, cols, rows } = useMemo(() => layout(flow), [flow]);
  const all = useMemo(() => links(flow, t('wfd.otherwise')), [flow, t]);
  // Row 0 is the start; nodes from row 1.
  const xOf = (col: number) => PAD + col * COL;
  const yOf = (row: number) => PAD + (row + 1) * ROW;
  const width = PAD * 2 + Math.max(cols - 1, 0) * COL + W;
  const height = PAD * 2 + rows * ROW + H;
  const startCol = places.get(flow.start)?.col ?? 0;
  const anchor = (p: Port): { x: number; y: number } => {
    if ('start' in p) return { x: xOf(startCol) + W / 2, y: PAD + 34 };
    const at = places.get(p.node) ?? { col: 0, row: 0 };
    return { x: xOf(at.col) + W / 2, y: yOf(at.row) + H };
  };
  const nodeOf = (p: Port) => ('start' in p ? undefined : p.node);
  const litLink = (l: Link) => lit.has(l.to) && ('start' in l.from || lit.has(l.from.node));
  // Several links may end on one node (a branch and « otherwise » right
  // after an insertion): each gets its own « + » and label, side by side.
  const spread = useMemo(() => {
    const seen = new Map<string, number>();
    const count = new Map<string, number>();
    for (const l of all) count.set(l.to, (count.get(l.to) ?? 0) + 1);
    return all.map((l) => {
      const k = seen.get(l.to) ?? 0;
      seen.set(l.to, k + 1);
      return { dx: (k - ((count.get(l.to) ?? 1) - 1) / 2) * 26 };
    });
  }, [all]);
  return (
    <div className="wfd-canvas" onClick={() => { onSelect(null); setMenu(null); }}>
      <div className="wfd-board" style={{ width, height }}>
        <svg className="wfd-links" width={width} height={height} aria-hidden="true">
          {all.map((l, i) => {
            const a = anchor(l.from);
            const to = places.get(l.to);
            if (!to) return null;
            const b = { x: xOf(to.col) + W / 2, y: yOf(to.row) };
            const mid = a.y + 22;
            return (
              <g key={i} className={litLink(l) ? 'lit' : undefined}>
                <path d={`M${String(a.x)} ${String(a.y)} V${String(mid)} H${String(b.x)} V${String(b.y - 6)}`} />
                <path className="tip" d={`M${String(b.x - 5)} ${String(b.y - 8)} L${String(b.x)} ${String(b.y - 1)} L${String(b.x + 5)} ${String(b.y - 8)}`} />
              </g>
            );
          })}
        </svg>
        <div className="wfd-start" style={{ left: xOf(startCol) + W / 2 - 50, top: PAD }}>
          {t('wfd.start')}
        </div>
        {all.map((l, i) => {
          const a = anchor(l.from);
          const to = places.get(l.to);
          if (!to) return null;
          const b = { x: xOf(to.col) + W / 2, y: yOf(to.row) };
          const from = nodeOf(l.from);
          const { dx } = spread[i] ?? { dx: 0 };
          return (
            <div key={i}>
              {l.label && (
                <span className="wfd-label" style={dx < 0 ? { left: b.x - 116, top: a.y + 24, width: 110, textAlign: 'right' } : { left: b.x + 6, top: a.y + 24 }} title={l.label}>
                  {l.label}
                </span>
              )}
              {editable && (
                <span className="wfd-add" style={{ left: b.x - 10 + dx, top: b.y - 30 }}>
                  <button
                    type="button"
                    aria-label={t('wfd.insertOn', { to: flow.nodes.find((n) => n.id === l.to)?.name ?? '', from: from ? (flow.nodes.find((n) => n.id === from)?.name ?? '') : t('wfd.start') })}
                    aria-expanded={menu === i}
                    onClick={(e) => { e.stopPropagation(); setMenu(menu === i ? null : i); }}
                  >
                    +
                  </button>
                  {menu === i && (
                    <span className="wfd-menu" role="menu">
                      {(['approval', 'condition', 'notify'] as const).map((k) => (
                        <button
                          key={k}
                          type="button"
                          role="menuitem"
                          onClick={(e) => { e.stopPropagation(); setMenu(null); onInsert(l, k); }}
                        >
                          <i className={`k-${k}`}>{KIND_MARK[k]}</i> {t(`wfd.kind.${k}` as Key)}
                        </button>
                      ))}
                    </span>
                  )}
                </span>
              )}
            </div>
          );
        })}
        {flow.nodes.map((n) => {
          const p = places.get(n.id) ?? { col: 0, row: 0 };
          const bad = problems(n).length > 0;
          return (
            <button
              key={n.id}
              type="button"
              className={`wfd-node k-${n.kind}${selected === n.id ? ' sel' : ''}${lit.has(n.id) ? ' lit' : ''}${bad ? ' bad' : ''}`}
              style={{ left: xOf(p.col), top: yOf(p.row), width: W, height: H }}
              aria-pressed={selected === n.id}
              aria-label={`${t(`wfd.kind.${n.kind}` as Key)} ${n.name || t('wfd.unnamed')}${bad ? ` (${t('wfd.incomplete')})` : ''}`}
              title={summary(n)}
              onClick={(e) => { e.stopPropagation(); setMenu(null); onSelect(n.id); }}
            >
              <span className="wfd-head" aria-hidden="true">
                <i>{KIND_MARK[n.kind]}</i>
                <b>{n.name || t('wfd.unnamed')}</b>
                {bad && <em aria-label={t('wfd.incomplete')}>!</em>}
              </span>
              <span className="wfd-sub" aria-hidden="true">{summary(n)}</span>
            </button>
          );
        })}
      </div>
    </div>
  );
}

const DAYS = [1, 2, 3, 4, 5, 6, 7] as const;
const TIMEZONE = (() => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
})();
const ZONES: readonly string[] = (() => {
  try {
    return (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.('timeZone') ?? [TIMEZONE, 'UTC'];
  } catch {
    return [TIMEZONE, 'UTC'];
  }
})();

function newRule(field: Rule['field']): Rule {
  switch (field) {
    case 'duration':
      return { field, op: 'gt', minutes: 240 };
    case 'actions':
      return { field, op: 'any_of', values: ['upload'] };
    case 'protocols':
      return { field, op: 'any_of', values: ['ssh'] };
    case 'requester_groups':
      return { field, op: 'any_of', groups: [] };
    case 'targets':
      return { field, op: 'in', targets: { nodes: [], assets: [] } };
    case 'time':
      return { field, op: 'outside', window: { days: [1, 2, 3, 4, 5], from: '08:00', to: '18:00', timezone: TIMEZONE } };
  }
}

/** One rule of a branch. */
function RuleEditor({ id, rule, labels, editable, onChange, onRemove }: { id: string; rule: Rule; labels: Labels; editable: boolean; onChange: (r: Rule) => void; onRemove: () => void }) {
  const t = useT();
  const field = (
    <select
      id={`${id}-field`}
      className="box"
      value={rule.field}
      disabled={!editable}
      aria-label={t('wfd.rule.field')}
      onChange={(e) => { onChange(newRule(e.target.value as Rule['field'])); }}
    >
      {(['duration', 'actions', 'protocols', 'requester_groups', 'targets', 'time'] as const).map((f) => (
        <option key={f} value={f}>
          {t(`wfd.field.${f}` as Key)}
        </option>
      ))}
    </select>
  );
  let body: ReactNode = null;
  switch (rule.field) {
    case 'duration':
      body = (
        <span className="wfd-inline">
          <select className="box" aria-label={t('wfd.rule.op')} disabled={!editable} value={rule.op} onChange={(e) => { onChange({ ...rule, op: e.target.value as Rule['op'] }); }}>
            <option value="gt">{t('wfd.op.gt')}</option>
            <option value="lte">{t('wfd.op.lte')}</option>
          </select>
          <input
            className="box num"
            type="number"
            min={0.25}
            max={744}
            step="any"
            aria-label={t('wfd.hours')}
            disabled={!editable}
            value={(rule.minutes ?? 60) / 60}
            onChange={(e) => { onChange({ ...rule, minutes: Math.max(1, Math.min(44640, Math.round(Number(e.target.value) * 60) || 1)) }); }}
          />{' '}
          {t('wfd.hoursUnit')}
        </span>
      );
      break;
    case 'actions':
      body = (
        <span className="checks">
          {ACTIONS.map((a) => (
            <label key={a} className="check">
              <input
                type="checkbox"
                disabled={!editable}
                checked={(rule.values ?? []).includes(a)}
                onChange={(e) => { onChange({ ...rule, values: e.target.checked ? [...(rule.values ?? []), a] : (rule.values ?? []).filter((x) => x !== a) }); }}
              />
              {t(`action.${a}`)}
            </label>
          ))}
        </span>
      );
      break;
    case 'protocols':
      body = (
        <input
          className="box"
          aria-label={t('wfd.field.protocols')}
          disabled={!editable}
          placeholder="ssh, rdp, postgresql"
          defaultValue={(rule.values ?? []).join(', ')}
          onBlur={(e) => {
            const v = [...new Set(e.target.value.toLowerCase().split(/[\s,;]+/).filter((x) => /^[a-z][a-z0-9]{0,19}$/.test(x)))].slice(0, 20);
            onChange({ ...rule, values: v });
          }}
        />
      );
      break;
    case 'requester_groups':
      body = (
        <span className="form wfd-sub-form">
          <Picker id={`${id}-groups`} label={t('policies.groups')} options={labels.groups} value={rule.groups ?? []} onChange={(v) => { onChange({ ...rule, groups: v }); }} labelOf={labels.label} />
        </span>
      );
      break;
    case 'targets':
      body = (
        <span className="form wfd-sub-form">
          <Picker
            id={`${id}-nodes`}
            label={t('policies.nodes')}
            options={labels.nodes}
            value={rule.targets?.nodes ?? []}
            onChange={(v) => { onChange({ ...rule, targets: { ...rule.targets, nodes: v } }); }}
            labelOf={labels.label}
          />
          <Picker
            id={`${id}-assets`}
            label={t('policies.assets')}
            options={labels.assets}
            value={rule.targets?.assets ?? []}
            onChange={(v) => { onChange({ ...rule, targets: { ...rule.targets, assets: v } }); }}
            labelOf={labels.label}
          />
        </span>
      );
      break;
    case 'time': {
      const w = rule.window ?? { days: [], from: '08:00', to: '18:00', timezone: TIMEZONE };
      body = (
        <span className="wfd-time">
          <select className="box" aria-label={t('wfd.rule.op')} disabled={!editable} value={rule.op} onChange={(e) => { onChange({ ...rule, op: e.target.value as Rule['op'] }); }}>
            <option value="outside">{t('wfd.op.outside')}</option>
            <option value="within">{t('wfd.op.within')}</option>
          </select>
          <span className="wfd-days" role="group" aria-label={t('wfd.days')}>
            {DAYS.map((d) => (
              <label key={d} className={w.days.includes(d) ? 'on' : undefined}>
                <input
                  type="checkbox"
                  disabled={!editable}
                  checked={w.days.includes(d)}
                  onChange={(e) => { onChange({ ...rule, window: { ...w, days: e.target.checked ? [...w.days, d].sort() : w.days.filter((x) => x !== d) } }); }}
                />
                {t(`wfd.day.${String(d)}` as Key)}
              </label>
            ))}
          </span>
          <span className="wfd-inline">
            <input className="box" type="time" aria-label={t('wfd.from')} disabled={!editable} value={w.from} onChange={(e) => { onChange({ ...rule, window: { ...w, from: e.target.value } }); }} />
            –
            <input className="box" type="time" aria-label={t('wfd.to')} disabled={!editable} value={w.to} onChange={(e) => { onChange({ ...rule, window: { ...w, to: e.target.value } }); }} />
            <select className="box" aria-label={t('wfd.timezone')} disabled={!editable} value={w.timezone ?? 'UTC'} onChange={(e) => { onChange({ ...rule, window: { ...w, timezone: e.target.value } }); }}>
              {[...new Set([w.timezone ?? 'UTC', ...ZONES])].map((z) => (
                <option key={z} value={z}>
                  {z}
                </option>
              ))}
            </select>
          </span>
        </span>
      );
      break;
    }
  }
  return (
    <li className="wfd-rule">
      <span className="wfd-inline">
        {field}
        {editable && (
          <button type="button" className="btn" aria-label={t('wfd.removeRule')} onClick={onRemove}>
            ×
          </button>
        )}
      </span>
      {body}
    </li>
  );
}

/** Where a port may lead: any node that does not lead back to it. */
function NextSelect({ id, label, flow, from, value, editable, onPick }: { id: string; label: string; flow: Flow; from: string; value: string; editable: boolean; onPick: (to: string) => void }) {
  const options = flow.nodes.filter((n) => n.id !== from && !reaches(flow, n.id, from));
  return (
    <>
      <label htmlFor={id} className="d">
        {label}
      </label>
      <select id={id} className="box" disabled={!editable} value={value} onChange={(e) => { onPick(e.target.value); }}>
        {options.map((n) => (
          <option key={n.id} value={n.id}>
            {n.name}
          </option>
        ))}
      </select>
    </>
  );
}

/** The settings of the selected node. */
function NodePanel({
  flow,
  node: n,
  labels,
  editable,
  channels,
  onFlow,
}: {
  flow: Flow;
  node: FlowNode;
  labels: Labels;
  editable: boolean;
  channels: readonly { id: string; label: string }[];
  onFlow: (f: Flow, select?: string | null) => void;
}) {
  const t = useT();
  const set = (x: Partial<FlowNode>) => { onFlow(update(flow, { ...n, ...x })); };
  const link = (p: Port, to: string) => {
    const f = connect(flow, p, to);
    if (f) onFlow(f);
  };
  const id = `wfd-${n.id}`;
  const missing = problems(n);
  return (
    <div className="form wfd-form">
      <div className="full sec">
        <b>{t(`wfd.kind.${n.kind}` as Key)}</b> <Info text={NOTE[n.kind](t)} />
      </div>
      <label htmlFor={`${id}-name`} className="d">
        {t('wfd.nodeName')}
      </label>
      <input id={`${id}-name`} className="box" maxLength={128} disabled={!editable} value={n.name} onChange={(e) => { set({ name: e.target.value }); }} />

      {n.kind === 'approval' && (
        <>
          <Picker id={`${id}-users`} label={t('wf.approverUsers')} options={labels.users} value={n.approvers?.users ?? []} onChange={(v) => { set({ approvers: { ...n.approvers, users: v } }); }} labelOf={labels.label} />
          <Picker id={`${id}-groups`} label={t('wf.approverGroups')} options={labels.groups} value={n.approvers?.groups ?? []} onChange={(v) => { set({ approvers: { ...n.approvers, groups: v } }); }} labelOf={labels.label} />
          <label htmlFor={`${id}-req`} className="d">
            {t('wf.required')}
          </label>
          <span>
            <input
              id={`${id}-req`}
              className="box num"
              type="number"
              min={1}
              max={10}
              disabled={!editable}
              value={n.required ?? 1}
              onChange={(e) => { set({ required: Math.max(1, Math.min(10, Number(e.target.value) || 1)) }); }}
            />{' '}
            <Info text={t('wf.requiredNote')} />
          </span>
          <span />
          <label className="check">
            <input
              type="checkbox"
              disabled={!editable}
              checked={(n.escalate_after_hours ?? 0) > 0}
              onChange={(e) => {
                if (e.target.checked) set({ escalate_after_hours: 4, escalate_to: { users: [], groups: [] } });
                else {
                  const rest: FlowNode = { ...n };
                  delete rest.escalate_after_hours;
                  delete rest.escalate_to;
                  onFlow(update(flow, rest));
                }
              }}
            />
            {t('wfd.escalate')}
          </label>
          {(n.escalate_after_hours ?? 0) > 0 && (
            <>
              <label htmlFor={`${id}-esc`} className="d">
                {t('wfd.escalateAfter')}
              </label>
              <span>
                <input
                  id={`${id}-esc`}
                  className="box num"
                  type="number"
                  min={1}
                  max={720}
                  disabled={!editable}
                  value={n.escalate_after_hours}
                  onChange={(e) => { set({ escalate_after_hours: Math.max(1, Math.min(720, Math.round(Number(e.target.value)) || 1)) }); }}
                />{' '}
                {t('wfd.hoursUnit')}
              </span>
              <Picker id={`${id}-eu`} label={t('wfd.escalateUsers')} options={labels.users} value={n.escalate_to?.users ?? []} onChange={(v) => { set({ escalate_to: { ...n.escalate_to, users: v } }); }} labelOf={labels.label} />
              <Picker id={`${id}-eg`} label={t('wfd.escalateGroups')} options={labels.groups} value={n.escalate_to?.groups ?? []} onChange={(v) => { set({ escalate_to: { ...n.escalate_to, groups: v } }); }} labelOf={labels.label} />
            </>
          )}
          <NextSelect id={`${id}-next`} label={t('wfd.next')} flow={flow} from={n.id} value={n.next ?? ''} editable={editable} onPick={(to) => { link({ node: n.id }, to); }} />
        </>
      )}

      {n.kind === 'notify' && (
        <>
          <Picker id={`${id}-ch`} label={t('wfd.channels')} options={channels} value={n.channels ?? []} onChange={(v) => { set({ channels: v }); }} labelOf={(x) => channels.find((c) => c.id === x)?.label ?? x.slice(0, 8)} />
          {channels.length === 0 && <p className="full f">{t('wfd.noChannelYet')}</p>}
          <NextSelect id={`${id}-next`} label={t('wfd.next')} flow={flow} from={n.id} value={n.next ?? ''} editable={editable} onPick={(to) => { link({ node: n.id }, to); }} />
        </>
      )}

      {n.kind === 'condition' && (
        <>
          {(n.branches ?? []).map((b, i) => {
            const bid = `${id}-b${String(i)}`;
            const setBranch = (x: Partial<typeof b>) => { set({ branches: (n.branches ?? []).map((y, j) => (j === i ? { ...y, ...x } : y)) }); };
            return (
              <fieldset key={i} className="full wfd-branch" aria-label={b.name}>
                <div className="wfd-inline">
                  <input className="box" aria-label={t('wfd.branchName')} maxLength={128} disabled={!editable} value={b.name} onChange={(e) => { setBranch({ name: e.target.value }); }} />
                  <select className="box" aria-label={t('wfd.match')} disabled={!editable} value={b.match ?? 'all'} onChange={(e) => { setBranch({ match: e.target.value as 'all' | 'any' }); }}>
                    <option value="all">{t('wfd.matchAll')}</option>
                    <option value="any">{t('wfd.matchAny')}</option>
                  </select>
                  {editable && (
                    <button type="button" className="btn kill" onClick={() => { onFlow(removeBranch(flow, n.id, i)); }}>
                      {t('wfd.removeBranch')}
                    </button>
                  )}
                </div>
                <ul className="wfd-rules">
                  {b.rules.map((r, k) => (
                    <RuleEditor
                      key={k}
                      id={`${bid}-r${String(k)}`}
                      rule={r}
                      labels={labels}
                      editable={editable}
                      onChange={(x) => { setBranch({ rules: b.rules.map((y, j) => (j === k ? x : y)) }); }}
                      onRemove={() => { setBranch({ rules: b.rules.filter((_, j) => j !== k) }); }}
                    />
                  ))}
                </ul>
                {editable && b.rules.length < 10 && (
                  <button type="button" className="btn" onClick={() => { setBranch({ rules: [...b.rules, newRule('duration')] }); }}>
                    + {t('wfd.addRule')}
                  </button>
                )}
                <div className="form">
                  <NextSelect id={`${bid}-next`} label={t('wfd.then')} flow={flow} from={n.id} value={b.next} editable={editable} onPick={(to) => { link({ node: n.id, branch: i }, to); }} />
                </div>
              </fieldset>
            );
          })}
          {editable && (n.branches ?? []).length < 8 && (
            <div className="full wfd-inline">
              <button type="button" className="btn" onClick={() => { onFlow(addBranch(flow, n.id, t('wfd.branchDefault', { n: (n.branches ?? []).length + 1 }), 'grant', t('wfd.grantName'))); }}>
                + {t('wfd.addBranch')}
              </button>
            </div>
          )}
          <NextSelect id={`${id}-otherwise`} label={t('wfd.otherwise')} flow={flow} from={n.id} value={n.otherwise ?? ''} editable={editable} onPick={(to) => { link({ node: n.id, otherwise: true }, to); }} />
        </>
      )}

      {(n.kind === 'grant' || n.kind === 'deny') && (
        <>
          <span className="d" id={`${id}-end`}>
            {t('wfd.endIs')}
          </span>
          <span className="checks" role="radiogroup" aria-labelledby={`${id}-end`}>
            {(['grant', 'deny'] as const).map((k) => (
              <label key={k} className="check">
                <input
                  type="radio"
                  name={`${id}-end`}
                  disabled={!editable}
                  checked={n.kind === k}
                  onChange={() => {
                    onFlow(update(flow, k === 'deny' ? { id: n.id, kind: 'deny', name: t('wfd.denyName'), message: '' } : { id: n.id, kind: 'grant', name: t('wfd.grantName') }));
                  }}
                />
                {t(`wfd.kind.${k}`)}
              </label>
            ))}
          </span>
          {n.kind === 'deny' && (
            <>
              <label htmlFor={`${id}-msg`} className="d">
                {t('wfd.message')}
              </label>
              <textarea id={`${id}-msg`} className="box" rows={3} maxLength={1000} disabled={!editable} value={n.message ?? ''} onChange={(e) => { set({ message: e.target.value }); }} />
            </>
          )}
        </>
      )}

      {missing.length > 0 && (
        <ul className="full callout bad wfd-missing" role="alert">
          {missing.map((m) => (
            <li key={m}>{t(m as Key)}</li>
          ))}
        </ul>
      )}
      {editable && n.kind !== 'grant' && n.kind !== 'deny' && (
        <div className="full actions">
          <button type="button" className="btn kill" onClick={() => { onFlow(remove(flow, n.id), null); }}>
            {t('wfd.removeNode')}
          </button>
        </div>
      )}
    </div>
  );
}

/** The workflow's settings: what may be asked, by whom, for how long. */
function SettingsPanel({ org, s, set, labels, editable }: { org: string; s: Settings; set: (x: Partial<Settings>) => void; labels: Labels; editable: boolean }) {
  const t = useT();
  // The labels of the page only know the accounts of saved workflows.
  const found = useAccountsById(org, s.accounts);
  const accountLabel = (id: string) => {
    const a = found.find((q) => q.data?.id === id)?.data;
    return a ? `${a.username}@${labels.label(a.asset_id)}` : labels.label(id);
  };
  return (
    <fieldset className="form wfd-form bare" disabled={!editable}>
      <label htmlFor="wf-name" className="d">
        {t('wf.name')}
      </label>
      <input id="wf-name" className="box" required maxLength={128} value={s.name} onChange={(e) => { set({ name: e.target.value }); }} />
      <label htmlFor="wf-desc" className="d">
        {t('wf.description')}
      </label>
      <input id="wf-desc" className="box" maxLength={1000} value={s.description} onChange={(e) => { set({ description: e.target.value }); }} />
      <span />
      <label className="check">
        <input type="checkbox" checked={s.active} onChange={(e) => { set({ active: e.target.checked }); }} />
        {t('wf.active')}
      </label>
      <label htmlFor="wf-priority" className="d">
        {t('wf.priority')}
      </label>
      <span>
        <input id="wf-priority" className="box num" type="number" min={0} max={10000} value={s.priority} onChange={(e) => { set({ priority: e.target.value }); }} />{' '}
        <Info text={t('wf.priorityNote')} />
      </span>
      <div className="full sec">
        <b>{t('wf.what')}</b>
      </div>
      <span />
      <label className="check">
        <input type="checkbox" checked={s.allTargets} onChange={(e) => { set({ allTargets: e.target.checked }); }} />
        {t('wf.allAccounts')}
      </label>
      {!s.allTargets && (
        <>
          <Picker id="wf-nodes" label={t('policies.nodes')} options={labels.nodes} value={s.nodes} onChange={(v) => { set({ nodes: v }); }} labelOf={labels.label} />
          <Picker id="wf-assets" label={t('wf.assets')} options={labels.assets} value={s.assets} onChange={(v) => { set({ assets: v }); }} labelOf={labels.label} />
          <label htmlFor="wf-accounts" className="d">
            {t('wf.accounts')}
          </label>
          <div className="picks">
            {s.accounts.map((v) => (
              <button key={v} type="button" className="tag pick" aria-label={t('policies.remove', { item: accountLabel(v) })} onClick={() => { set({ accounts: s.accounts.filter((x) => x !== v) }); }}>
                {accountLabel(v)} ×
              </button>
            ))}
            {editable && (
              <AccountCombo
                org={org}
                id="wf-accounts"
                label={t('wf.accounts')}
                value=""
                exclude={s.accounts}
                disabled={s.accounts.length >= 200}
                placeholder={t('policies.add')}
                onChange={(v) => { set({ accounts: [...s.accounts, v] }); }}
              />
            )}
          </div>
          {s.nodes.length + s.assets.length + s.accounts.length === 0 && (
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
            <input type="checkbox" checked={s.actions.includes(a)} onChange={(e) => { set({ actions: e.target.checked ? [...s.actions, a] : s.actions.filter((x) => x !== a) }); }} />
            {t(`action.${a}`)}
          </label>
        ))}
      </span>
      <label htmlFor="wf-max" className="d">
        {t('wf.maxDuration')}
      </label>
      <span>
        <input id="wf-max" className="box num" type="number" min={0.25} max={744} step="any" value={s.maxHours} onChange={(e) => { set({ maxHours: e.target.value }); }} />{' '}
        <Info text={t('wf.maxDurationNote')} />
      </span>
      <label htmlFor="wf-pending" className="d">
        {t('wf.pendingHours')}
      </label>
      <span>
        <input id="wf-pending" className="box num" type="number" min={1} max={720} value={s.pendingHours} onChange={(e) => { set({ pendingHours: e.target.value }); }} />{' '}
        <Info text={t('wf.pendingHoursNote')} />
      </span>
      <div className="full sec">
        <b>{t('wf.who')}</b>
      </div>
      <span />
      <label className="check">
        <input type="checkbox" checked={s.allRequesters} onChange={(e) => { set({ allRequesters: e.target.checked }); }} />
        {t('wf.allMembers')}
      </label>
      {!s.allRequesters && (
        <>
          <Picker id="wf-users" label={t('policies.users')} options={labels.users} value={s.users} onChange={(v) => { set({ users: v }); }} labelOf={labels.label} />
          <Picker id="wf-groups" label={t('policies.groups')} options={labels.groups} value={s.groups} onChange={(v) => { set({ groups: v }); }} labelOf={labels.label} />
          {s.users.length + s.groups.length === 0 && (
            <p className="full callout bad" role="alert">
              {t('wf.noRequester')}
            </p>
          )}
        </>
      )}
    </fieldset>
  );
}

/** A made-up request through the workflow: the path it would take. */
function TryPanel({
  org,
  workflow,
  labels,
  dirty,
  canSaveDraft,
  saveDraft,
  onResult,
}: {
  org: string;
  workflow: ApprovalWorkflow | undefined;
  labels: Labels;
  dirty: boolean;
  canSaveDraft: boolean;
  saveDraft: () => Promise<unknown>;
  onResult: (r: ApprovalWorkflowSimulationResult | null) => void;
}) {
  const t = useT();
  const sim = useSimulateWorkflow(org);
  const [requester, setRequester] = useState('');
  const [account, setAccount] = useState<string | undefined>();
  const [actions, setActions] = useState<PolicyAction[]>(['connect']);
  const [hours, setHours] = useState('1');
  const [start, setStart] = useState('');
  // null: follow the workflow (its draft when it has one).
  const [onDraft, setOnDraft] = useState<boolean | null>(null);
  const [ranDraft, setRanDraft] = useState(false);
  const [saving, setSaving] = useState(false);
  if (!workflow) return <p className="f wfd-pad">{t('wfd.tryAfterCreate')}</p>;
  const draft = dirty || (onDraft ?? Boolean(workflow.draft));
  const res = sim.data;
  const run = async () => {
    onResult(null);
    if (dirty) {
      if (!canSaveDraft) return;
      setSaving(true);
      try {
        await saveDraft();
        setOnDraft(true);
      } finally {
        setSaving(false);
      }
    }
    const minutes = Math.round(Number(hours) * 60);
    sim.mutate(
      {
        id: workflow.id,
        body: {
          requester_id: requester,
          account_id: account ?? '',
          actions,
          duration_minutes: Math.max(15, Math.min(MAX_REQUEST_MINUTES, minutes || 60)),
          ...(start ? { starts_at: new Date(start).toISOString() } : {}),
          draft,
        },
      },
      { onSuccess: (r) => { setRanDraft(draft); onResult(r); } },
    );
  };
  return (
    <div className="form wfd-form">
      <div className="full sec">
        <b>{t('wfd.tab.try')}</b> <Info text={t('wfd.tryNote')} />
      </div>
      <label htmlFor="wfd-try-who" className="d">
        {t('wfd.tryRequester')}
      </label>
      <select id="wfd-try-who" className="box" value={requester} onChange={(e) => { setRequester(e.target.value); sim.reset(); }}>
        <option value="">—</option>
        {labels.users.map((u) => (
          <option key={u.id} value={u.id}>
            {u.label}
          </option>
        ))}
      </select>
      <AccountSelect org={org} idPrefix="wfd-try" assets={labels.assets} onPick={(a) => { setAccount(a?.id); sim.reset(); }} />
      <span className="d" id="wfd-try-actions">
        {t('wf.actions')}
      </span>
      <span className="checks" role="group" aria-labelledby="wfd-try-actions">
        {ACTIONS.map((a) => (
          <label key={a} className="check">
            <input type="checkbox" checked={actions.includes(a)} onChange={(e) => { setActions((cur) => (e.target.checked ? [...cur, a] : cur.filter((x) => x !== a))); }} />
            {t(`action.${a}`)}
          </label>
        ))}
      </span>
      <label htmlFor="wfd-try-h" className="d">
        {t('wfd.tryDuration')}
      </label>
      <span>
        <input id="wfd-try-h" className="box num" type="number" min={0.25} max={744} step="any" value={hours} onChange={(e) => { setHours(e.target.value); }} /> {t('wfd.hoursUnit')}
      </span>
      <label htmlFor="wfd-try-start" className="d">
        {t('wfd.tryStart')}
      </label>
      <input id="wfd-try-start" className="box" type="datetime-local" value={start} onChange={(e) => { setStart(e.target.value); }} />
      {workflow.draft && !dirty && (
        <>
          <span />
          <label className="check">
            <input type="checkbox" checked={draft} onChange={(e) => { setOnDraft(e.target.checked); sim.reset(); }} />
            {t('wfd.tryDraft')}
          </label>
        </>
      )}
      <div className="full actions">
        <button type="button" className="btn pri" disabled={!requester || !account || actions.length === 0 || sim.isPending || saving || (dirty && !canSaveDraft)} onClick={() => void run()}>
          {dirty ? t('wfd.trySaving') : t('wfd.tryRun')}
        </button>
      </div>
      {sim.isError && (
        <div className="full">
          <ErrorLine error={sim.error} />
        </div>
      )}
      {res && (
        <div className={`full callout wfd-result o-${res.applies ? (res.outcome ?? 'none') : 'none'}`} role="status">
          {!res.applies ? (
            <b>{t(`wfd.reason.${res.reason ?? 'targets'}` as Key)}</b>
          ) : (
            <>
              <b>{t(`wfd.outcome.${res.outcome ?? 'approval'}` as Key, { n: res.stages.length })}</b>
              {res.message && <div>« {res.message} »</div>}
              <ol className="wfd-path">
                {res.path.map((p, i) => (
                  <li key={i}>
                    {p.name}
                    {p.kind === 'condition' && <span className="f"> → {p.branch ?? t('wfd.otherwise')}</span>}
                  </li>
                ))}
              </ol>
              {res.chosen_other && <div className="f">{t('wfd.chosenOther', { name: res.chosen_other.name })}</div>}
              {!res.chosen && !res.chosen_other && <div className="f">{t('wfd.notActive')}</div>}
              <div className="f">{t('wfd.onVersion', { v: res.version, which: ranDraft ? t('wfd.theDraft') : t('wfd.thePublished') })}</div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

/** The published versions; one may be taken back as the canvas. */
function VersionsPanel({ org, workflow, editable, onTake }: { org: string; workflow: ApprovalWorkflow | undefined; editable: boolean; onTake: (d: Definition, v: number) => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const versions = useWorkflowVersions(org, workflow?.id ?? '', workflow !== undefined);
  if (!workflow) return <p className="f wfd-pad">{t('wfd.versionsAfterCreate')}</p>;
  if (versions.isError) return <ErrorLine error={versions.error} />;
  return (
    <ol className="wfd-versions">
      {(versions.data?.items ?? []).map((v) => (
        <li key={v.version} className={v.version === workflow.version ? 'cur' : undefined}>
          <b>v{v.version}</b> <time>{fmt.stamp(v.published_at)}</time>
          {v.published_by && <span className="d"> · {v.published_by.name}</span>}
          {v.version === workflow.version && <span className="tag">{t('wfd.current')}</span>}
          <span className="f">
            {' '}
            · {t('wfd.versionShape', { n: v.definition.flow.nodes.length })}
          </span>
          {editable && v.version !== workflow.version && (
            <button type="button" className="btn" onClick={() => { onTake(v.definition, v.version); }}>
              {t('wfd.takeBack')}
            </button>
          )}
        </li>
      ))}
    </ol>
  );
}

/** The designer of one workflow, or of a new one. */
export function WorkflowDesigner({ org, workflow, labels, editable, onDone }: { org: string; workflow: ApprovalWorkflow | undefined; labels: Labels; editable: boolean; onDone: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const saveWf = useSaveWorkflow(org);
  const draft = useWorkflowDraft(org);
  const del = useDeleteWorkflow(org);
  const chans = useNotificationChannels(org);
  const channels = useMemo(() => (chans.data?.items ?? []).map((c) => ({ id: c.id, label: c.name })), [chans.data]);
  const start: Definition | undefined = workflow?.draft ?? workflow;
  const [s, setS] = useState<Settings>(() => settingsOf(start));
  const [flow, setFlowState] = useState<Flow>(
    () =>
      start?.flow ??
      flowOfStages([{ name: t('wf.stageDefault', { n: 1 }), required: 1, approvers: { users: [], groups: [] } }], t('wfd.grantName')),
  );
  const [selected, setSelected] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>(workflow ? 'node' : 'settings');
  const [dirty, setDirty] = useState(false);
  const [lit, setLit] = useState<ReadonlySet<string>>(new Set());
  const [confirming, setConfirming] = useState(false);
  const [notice, setNotice] = useState('');
  const set = (x: Partial<Settings>) => { setS((cur) => ({ ...cur, ...x })); setDirty(true); setNotice(''); };
  const setFlow = (f: Flow, select?: string | null) => {
    setFlowState(f);
    setDirty(true);
    setLit(new Set());
    setNotice('');
    if (select !== undefined) setSelected(select);
  };
  const channelName = (id: string) => channels.find((c) => c.id === id)?.label ?? id.slice(0, 8);
  const summary = useSummary(labels, channelName);
  const node = flow.nodes.find((n) => n.id === selected);
  const incomplete = flow.nodes.filter((n) => problems(n).length > 0);
  const maxMinutes = Math.round(Number(s.maxHours) * 60);
  const settingsOK =
    s.name.trim() !== '' &&
    s.actions.length > 0 &&
    Number.isFinite(maxMinutes) &&
    maxMinutes >= 15 &&
    maxMinutes <= MAX_REQUEST_MINUTES &&
    (s.allTargets || s.nodes.length + s.assets.length + s.accounts.length > 0) &&
    (s.allRequesters || s.users.length + s.groups.length > 0);
  const ready = settingsOK && incomplete.length === 0;
  const busy = saveWf.isPending || draft.save.isPending || draft.discard.isPending || del.isPending;
  const error = saveWf.error ?? draft.save.error ?? draft.discard.error ?? del.error;
  const approvals = flow.nodes.filter((n) => n.kind === 'approval').length;

  const publish = () => {
    if (!ready) return;
    saveWf.mutate(
      { ...(workflow ? { id: workflow.id } : {}), body: bodyOf(s, flow) },
      {
        onSuccess: (w) => {
          setDirty(false);
          setNotice(t('wfd.published', { v: w.version }));
          if (!workflow) onDone();
        },
      },
    );
  };
  const saveDraft = () => {
    if (!workflow) return Promise.resolve();
    return draft.save.mutateAsync({ id: workflow.id, body: bodyOf(s, flow) }).then(() => {
      setDirty(false);
      setNotice(t('wfd.draftSaved'));
    });
  };
  const discard = () => {
    if (!workflow) return;
    draft.discard.mutate(workflow.id, {
      onSuccess: (w) => {
        setS(settingsOf(w));
        setFlowState(w.flow);
        setDirty(false);
        setSelected(null);
        setNotice(t('wfd.draftDropped'));
      },
    });
  };
  const destroy = () => {
    if (!workflow) return;
    if (!confirming) {
      setConfirming(true);
      return;
    }
    del.mutate(workflow.id, { onSuccess: onDone });
  };
  const onInsert = (at: Link, kind: 'approval' | 'notify' | 'condition') => {
    const r = insert(flow, at, kind, t(`wfd.new.${kind}` as Key), t('wfd.branchDefault', { n: 1 }));
    setFlow(r.flow, r.id);
    setTab('node');
  };

  let state: ReactNode;
  if (!workflow) state = <span className="tag">{t('wfd.notCreated')}</span>;
  else if (dirty) state = <span className="tag wfd-warn">{t('wfd.unsaved')}</span>;
  else if (workflow.draft) state = <span className="tag wfd-warn">{t('wfd.draftOf', { at: fmt.dateTime(workflow.draft.saved_at), by: workflow.draft.saved_by.name })}</span>;
  else state = <span className="tag">{t('wfd.publishedV', { v: workflow.version, at: fmt.dateTime(workflow.published_at) })}</span>;

  return (
    <section className="wfd" aria-label={t('wfd.title')}>
      <div className="wfd-bar">
        <button type="button" className="btn" onClick={onDone} aria-label={t('wfd.back')}>
          ←
        </button>
        <b>{workflow ? t('wfd.titleOf', { name: workflow.name }) : t('wf.new')}</b>
        {state}
        <span className="f wfd-count">{t('wfd.counts', { n: flow.nodes.length, a: approvals })}</span>
        {editable && (
          <span className="r">
            {workflow?.draft && !dirty && (
              <button type="button" className="btn" disabled={busy} onClick={discard}>
                {t('wfd.discard')}
              </button>
            )}
            {workflow && (
              <button type="button" className="btn" disabled={busy || !dirty || !ready} onClick={() => void saveDraft()}>
                {t('wfd.saveDraft')}
              </button>
            )}
            <button type="button" className="btn pri" disabled={busy || !ready || (!dirty && !workflow?.draft && workflow !== undefined)} onClick={publish}>
              {workflow ? t('wfd.publish') : t('wfd.createPublish')}
            </button>
          </span>
        )}
      </div>
      {(error || notice || (!ready && editable)) && (
        <div className="wfd-notes">
          {error && <ErrorLine error={error} />}
          {notice && <p className="callout" role="status">{notice}</p>}
          {editable && !settingsOK && <p className="f">{t('wfd.settingsMissing')}</p>}
          {editable && incomplete.length > 0 && <p className="f">{t('wfd.nodesMissing', { names: incomplete.map((n) => n.name).join(', ') })}</p>}
        </div>
      )}
      <div className="wfd-split">
        <Canvas
          flow={flow}
          selected={selected}
          lit={lit}
          editable={editable}
          summary={summary}
          onSelect={(id) => { setSelected(id); if (id) setTab('node'); }}
          onInsert={onInsert}
        />
        <aside className="wfd-side">
          <div className="wfd-tabs" role="tablist">
            {(['node', 'settings', 'try', 'versions'] as const).map((k) => (
              <button key={k} type="button" role="tab" aria-selected={tab === k} className={tab === k ? 'on' : undefined} onClick={() => { setTab(k); }}>
                {t(`wfd.tab.${k}` as Key)}
              </button>
            ))}
          </div>
          <div className="wfd-panel">
            {tab === 'node' &&
              (node ? (
                <NodePanel key={node.id} flow={flow} node={node} labels={labels} editable={editable} channels={channels} onFlow={setFlow} />
              ) : (
                <div className="wfd-pad">
                  <p className="d">{t('wfd.pickNode')}</p>
                  <ul className="wfd-legend">
                    {(['approval', 'condition', 'notify', 'grant', 'deny'] as const).map((k) => (
                      <li key={k}>
                        <i className={`k-${k}`}>{KIND_MARK[k]}</i> <b>{t(`wfd.kind.${k}` as Key)}</b> <Info text={t(`wfd.help.${k}` as Key)} />
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            {tab === 'settings' && <SettingsPanel org={org} s={s} set={set} labels={labels} editable={editable} />}
            {tab === 'try' && (
              <TryPanel
                org={org}
                workflow={workflow}
                labels={labels}
                dirty={dirty}
                canSaveDraft={editable && ready}
                saveDraft={saveDraft}
                onResult={(r) => { setLit(new Set(r?.applies ? r.path.map((p) => p.node) : [])); }}
              />
            )}
            {tab === 'versions' && (
              <VersionsPanel
                org={org}
                workflow={workflow}
                editable={editable}
                onTake={(d, v) => {
                  setS(settingsOf(d));
                  setFlow(d.flow, null);
                  setNotice(t('wfd.takenBack', { v }));
                }}
              />
            )}
          </div>
          {editable && workflow && (
            <div className="wfd-danger">
              <button className="btn kill" type="button" disabled={busy} onClick={destroy}>
                {confirming ? t('wf.deleteConfirm') : t('wf.delete')}
              </button>
            </div>
          )}
        </aside>
      </div>
    </section>
  );
}
