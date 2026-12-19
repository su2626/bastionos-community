// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Schemas } from './http';
import type { T } from './i18n';

/*
 * The flow of an approval workflow (premium ADR-0012), as the designer
 * edits it: a graph of approvals, conditions, copies and ends without
 * cycles. These helpers keep it whole while it is edited (inserting on a
 * link, removing a node, dropping what no longer leads anywhere) and lay it
 * out top-down for the canvas. The module checks it again on save.
 */

export type Flow = Schemas['ApprovalFlow'];
export type FlowNode = Schemas['ApprovalNode'];
export type FlowKind = FlowNode['kind'];
export type Branch = Schemas['ApprovalBranch'];
export type Rule = Schemas['ApprovalRule'];
export type PathStep = Schemas['ApprovalPathStep'];

/** Where a link starts: a node's next, a branch, or a condition's otherwise. */
export type Port = { node: string; branch?: number; otherwise?: boolean } | { start: true };

/** A link of the canvas. */
export interface Link {
  from: Port;
  to: string;
  label?: string;
}

/** A node id not used yet in the flow, from a kind. */
export function freshId(flow: Flow, kind: FlowKind): string {
  const used = new Set(flow.nodes.map((n) => n.id));
  for (let i = 1; ; i++) {
    const id = `${kind}-${String(i)}`;
    if (!used.has(id)) return id;
  }
}

/** The ids a node leads to, in drawing order. */
export function nextOf(n: FlowNode): string[] {
  switch (n.kind) {
    case 'approval':
    case 'notify':
      return n.next ? [n.next] : [];
    case 'condition':
      return [...(n.branches ?? []).map((b) => b.next), ...(n.otherwise ? [n.otherwise] : [])];
    default:
      return [];
  }
}

/** Every link, the start's first. */
export function links(flow: Flow, otherwiseLabel: string): Link[] {
  const out: Link[] = [{ from: { start: true }, to: flow.start }];
  for (const n of flow.nodes) {
    if ((n.kind === 'approval' || n.kind === 'notify') && n.next) out.push({ from: { node: n.id }, to: n.next });
    if (n.kind === 'condition') {
      (n.branches ?? []).forEach((b, i) => out.push({ from: { node: n.id, branch: i }, to: b.next, label: b.name }));
      if (n.otherwise) out.push({ from: { node: n.id, otherwise: true }, to: n.otherwise, label: otherwiseLabel });
    }
  }
  return out;
}

function retarget(flow: Flow, from: Port, to: string): Flow {
  if ('start' in from) return { ...flow, start: to };
  return {
    ...flow,
    nodes: flow.nodes.map((n) => {
      if (n.id !== from.node) return n;
      if (from.branch !== undefined) return { ...n, branches: (n.branches ?? []).map((b, i) => (i === from.branch ? { ...b, next: to } : b)) };
      if (from.otherwise) return { ...n, otherwise: to };
      return { ...n, next: to };
    }),
  };
}

/** Drops the nodes the start no longer reaches. */
export function prune(flow: Flow): Flow {
  const byId = new Map(flow.nodes.map((n) => [n.id, n]));
  const seen = new Set<string>();
  const stack = [flow.start];
  while (stack.length) {
    const id = stack.pop() ?? '';
    if (seen.has(id)) continue;
    const n = byId.get(id);
    if (!n) continue;
    seen.add(id);
    stack.push(...nextOf(n));
  }
  return { ...flow, nodes: flow.nodes.filter((n) => seen.has(n.id)) };
}

/** Default contents of a new node; ends are named by the caller. */
export function blank(flow: Flow, kind: FlowKind, name: string, next: string): FlowNode {
  const id = freshId(flow, kind);
  switch (kind) {
    case 'approval':
      return { id, kind, name, next, required: 1, approvers: { users: [], groups: [] } };
    case 'notify':
      return { id, kind, name, next, channels: [] };
    case 'condition':
      return { id, kind, name, branches: [], otherwise: next };
    case 'deny':
      return { id, kind, name, message: '' };
    default:
      return { id, kind, name };
  }
}

/**
 * Inserts a new node on a link: it leads to where the link led. A new
 * condition starts with one branch that also leads there, to be filled.
 */
export function insert(flow: Flow, at: Link, kind: 'approval' | 'notify' | 'condition', name: string, branchName: string): { flow: Flow; id: string } {
  const n = blank(flow, kind, name, at.to);
  if (kind === 'condition') n.branches = [{ name: branchName, match: 'all', rules: [], next: at.to }];
  const added = { ...flow, nodes: [...flow.nodes, n] };
  return { flow: retarget(added, at.from, n.id), id: n.id };
}

/**
 * Removes a node. What led to it leads to where it led (a condition: to
 * its otherwise); an end cannot be removed, only changed.
 */
export function remove(flow: Flow, id: string): Flow {
  const n = flow.nodes.find((x) => x.id === id);
  if (!n || n.kind === 'grant' || n.kind === 'deny') return flow;
  const to = n.kind === 'condition' ? (n.otherwise ?? '') : (n.next ?? '');
  const swap = (x: string) => (x === id ? to : x);
  const nodes = flow.nodes
    .filter((x) => x.id !== id)
    .map((x): FlowNode => {
      const y = { ...x };
      if (y.next !== undefined) y.next = swap(y.next);
      if (y.otherwise !== undefined) y.otherwise = swap(y.otherwise);
      if (y.branches) y.branches = y.branches.map((b) => ({ ...b, next: swap(b.next) }));
      return y;
    });
  return prune({ start: flow.start === id ? to : flow.start, nodes });
}

/** Replaces one node, keeping its place. */
export function update(flow: Flow, n: FlowNode): Flow {
  return { ...flow, nodes: flow.nodes.map((x) => (x.id === n.id ? n : x)) };
}

/** Adds a branch to a condition, leading to a new end of the given kind. */
export function addBranch(flow: Flow, id: string, branchName: string, endKind: 'grant' | 'deny', endName: string): Flow {
  const end = blank(flow, endKind, endName, '');
  const nodes = flow.nodes.map((n) =>
    n.id === id ? { ...n, branches: [...(n.branches ?? []), { name: branchName, match: 'all' as const, rules: [], next: end.id }] } : n,
  );
  return { ...flow, nodes: [...nodes, end] };
}

/** Removes a branch; what only it reached goes with it. */
export function removeBranch(flow: Flow, id: string, i: number): Flow {
  return prune({ ...flow, nodes: flow.nodes.map((n) => (n.id === id ? { ...n, branches: (n.branches ?? []).filter((_, j) => j !== i) } : n)) });
}

/** Points a port at an existing node, unless that makes a loop. */
export function connect(flow: Flow, from: Port, to: string): Flow | undefined {
  if (!('start' in from) && reaches(flow, to, from.node)) return undefined;
  return prune(retarget(flow, from, to));
}

/** Whether a path leads from a to b (a === b counts). */
export function reaches(flow: Flow, a: string, b: string): boolean {
  const byId = new Map(flow.nodes.map((n) => [n.id, n]));
  const seen = new Set<string>();
  const stack = [a];
  while (stack.length) {
    const id = stack.pop() ?? '';
    if (id === b) return true;
    if (seen.has(id)) continue;
    seen.add(id);
    const n = byId.get(id);
    if (n) stack.push(...nextOf(n));
  }
  return false;
}

/** What is still missing in a node before it can be saved, as message keys. */
export function problems(n: FlowNode): string[] {
  const out: string[] = [];
  if (!n.name.trim()) out.push('wfd.p.name');
  switch (n.kind) {
    case 'approval': {
      const users = n.approvers?.users?.length ?? 0;
      const groups = n.approvers?.groups?.length ?? 0;
      if (users + groups === 0) out.push('wfd.p.approvers');
      else if (groups === 0 && users < (n.required ?? 1)) out.push('wfd.p.required');
      if ((n.escalate_after_hours ?? 0) > 0 && (n.escalate_to?.users?.length ?? 0) + (n.escalate_to?.groups?.length ?? 0) === 0) out.push('wfd.p.escalation');
      break;
    }
    case 'notify':
      if ((n.channels?.length ?? 0) === 0) out.push('wfd.p.channels');
      break;
    case 'condition':
      if ((n.branches?.length ?? 0) === 0) out.push('wfd.p.branches');
      else if ((n.branches ?? []).some((b) => b.rules.length === 0 || !b.name.trim())) out.push('wfd.p.rules');
      break;
    case 'deny':
      if (!n.message?.trim()) out.push('wfd.p.message');
      break;
  }
  return out;
}

/** The flow of ordered stages (the form of the first version). */
export function flowOfStages(stages: readonly Schemas['ApprovalStageInput'][], grantName: string): Flow {
  const nodes: FlowNode[] = stages.map((s, i) => ({
    id: `approval-${String(i + 1)}`,
    kind: 'approval',
    name: s.name,
    next: i + 1 < stages.length ? `approval-${String(i + 2)}` : 'grant',
    approvers: s.approvers,
    required: s.required,
  }));
  nodes.push({ id: 'grant', kind: 'grant', name: grantName });
  return { start: 'approval-1', nodes };
}

/** A position on the canvas, in grid units: col across, row down. */
export interface Place {
  col: number;
  row: number;
}

/**
 * Lays the flow out top-down: a node's row is its longest distance from
 * the start (so that every link goes down), its column the middle of what
 * it leads to on the tree of first visits, leaves side by side.
 */
export function layout(flow: Flow): { places: Map<string, Place>; cols: number; rows: number } {
  const byId = new Map(flow.nodes.map((n) => [n.id, n]));
  // Rows: longest path from the start, over a topological order.
  const indeg = new Map<string, number>(flow.nodes.map((n) => [n.id, 0]));
  for (const n of flow.nodes) for (const x of new Set(nextOf(n))) indeg.set(x, (indeg.get(x) ?? 0) + 1);
  const row = new Map<string, number>([[flow.start, 0]]);
  const queue = flow.nodes.filter((n) => (indeg.get(n.id) ?? 0) === 0).map((n) => n.id);
  while (queue.length) {
    const id = queue.shift() ?? '';
    const n = byId.get(id);
    if (!n) continue;
    for (const x of new Set(nextOf(n))) {
      row.set(x, Math.max(row.get(x) ?? 0, (row.get(id) ?? 0) + 1));
      const d = (indeg.get(x) ?? 0) - 1;
      indeg.set(x, d);
      if (d === 0) queue.push(x);
    }
  }
  // Columns: a tree of first visits from the start.
  const col = new Map<string, number>();
  const visited = new Set<string>();
  let leaf = 0;
  const walk = (id: string): number => {
    visited.add(id);
    const n = byId.get(id);
    const kids = n ? [...new Set(nextOf(n))].filter((x) => !visited.has(x) && byId.has(x)) : [];
    // A child is the node's own when no other node reached it first, and
    // when it sits below: a shared end stays under its first parent.
    const own: number[] = [];
    for (const k of kids) if (!visited.has(k)) own.push(walk(k));
    const c = own.length ? (Math.min(...own) + Math.max(...own)) / 2 : leaf++;
    col.set(id, c);
    return c;
  };
  if (byId.has(flow.start)) walk(flow.start);
  for (const n of flow.nodes) if (!col.has(n.id)) col.set(n.id, leaf++);
  const places = new Map<string, Place>();
  let rows = 0;
  for (const n of flow.nodes) {
    const r = row.get(n.id) ?? 0;
    rows = Math.max(rows, r + 1);
    places.set(n.id, { col: col.get(n.id) ?? 0, row: r });
  }
  return { places, cols: Math.max(leaf, 1), rows };
}

/** A one-line summary of a flow for the list: approvals and conditions. */
export function flowLine(flow: Flow, t: T): string {
  const a = flow.nodes.filter((n) => n.kind === 'approval');
  const c = flow.nodes.filter((n) => n.kind === 'condition').length;
  const parts = [a.map((n) => `${n.name} (${String(n.required ?? 1)})`).join(' → ') || t('wfd.noApproval')];
  if (c) parts.push(t('wfd.conditionsN', { n: c }));
  return parts.join(' · ');
}
