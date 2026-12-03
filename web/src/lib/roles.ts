// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import type { Group, GroupMembership } from './identities';
import type { Key } from './messages';

/*
 * Administrative roles (EP-AUTHZ-01, ADR-0006), bound per organization to a
 * member or to a group: the built-in ones (administrator, auditor and the
 * roles by function, ADR-0044) and the custom roles an organization defines
 * by choosing permissions (ADR-0045). A member without a role administers
 * nothing; what they may connect to is decided by access policies, a
 * separate model.
 */

export type Role = Schemas['Role'];
export type RoleBinding = Schemas['RoleBinding'];

/** The roles, from the most to the least powerful. */
export const ROLES: readonly Role[] = ['org_admin', 'org_auditor', 'org_operator', 'org_access_manager', 'org_supervisor', 'org_responder'];

export type CustomRole = Schemas['CustomRole'];

/** A role that can be held: a built-in one, or a custom role of the organization. */
export interface RoleRef {
  /** The built-in name, or `custom:` and the custom role's id. */
  key: string;
  builtin?: Role;
  custom?: CustomRole;
}

/** Every role of an organization: the built-in ones first, then its own by name. */
export function roleRefs(customs: readonly CustomRole[] = []): RoleRef[] {
  return [...ROLES.map((r): RoleRef => ({ key: r, builtin: r })), ...customs.map((c): RoleRef => ({ key: `custom:${c.id}`, custom: c }))];
}

/** The key of the role a binding gives. */
export function bindingKey(b: RoleBinding): string {
  return b.custom_role_id ? `custom:${b.custom_role_id}` : (b.role ?? '');
}

/** What to send to bind this role. */
export function refBody(ref: RoleRef): { role: Role } | { custom_role_id: string } {
  return ref.custom ? { custom_role_id: ref.custom.id } : { role: ref.builtin ?? 'org_auditor' };
}

type Translate = (key: Key, vars?: Record<string, string | number>) => string;

/** A role's name: translated for a built-in one, as written for a custom one. */
export function refName(t: Translate, ref: RoleRef, system: boolean): string {
  return ref.custom ? ref.custom.name : t(roleLabel(ref.builtin ?? 'org_auditor', system));
}

/** What a role allows, in one line. */
export function refHint(t: Translate, ref: RoleRef, system: boolean): string {
  if (!ref.custom) return t(roleHint(ref.builtin ?? 'org_auditor', system));
  return ref.custom.description || t('roles.customHint', { n: ref.custom.permissions.length });
}

export function useCustomRoles(org: string, enabled: boolean) {
  return useQuery({
    queryKey: ['custom-roles', org],
    queryFn: ({ signal }) => api<Schemas['CustomRoleList']>('GET', `/orgs/${org}/roles`, undefined, signal),
    enabled: enabled && org !== '',
  });
}

function useAfterRoleChange(org: string) {
  const qc = useQueryClient();
  return async () => {
    await qc.invalidateQueries({ queryKey: ['custom-roles', org] });
    // Whoever holds the role, the caller included, has new rights at once.
    await qc.invalidateQueries({ queryKey: ['permissions', org] });
  };
}

export function useCreateCustomRole(org: string) {
  const after = useAfterRoleChange(org);
  return useMutation({
    mutationFn: (body: Schemas['CustomRoleCreate']) => api<CustomRole>('POST', `/orgs/${org}/roles`, body),
    onSuccess: after,
  });
}

export function useUpdateCustomRole(org: string) {
  const after = useAfterRoleChange(org);
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: Schemas['CustomRoleUpdate'] }) => api<CustomRole>('PATCH', `/orgs/${org}/roles/${id}`, body),
    onSuccess: after,
  });
}

export function useDeleteCustomRole(org: string) {
  const after = useAfterRoleChange(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/roles/${id}`),
    onSuccess: after,
  });
}

export function useRoleBindings(org: string, enabled: boolean) {
  return useQuery({
    queryKey: ['role-bindings', org],
    queryFn: ({ signal }) => api<Schemas['RoleBindingList']>('GET', `/orgs/${org}/role-bindings`, undefined, signal),
    enabled: enabled && org !== '',
  });
}

function useAfterChange(org: string) {
  const qc = useQueryClient();
  return async () => {
    await qc.invalidateQueries({ queryKey: ['role-bindings', org] });
    // A custom role counts who holds it.
    await qc.invalidateQueries({ queryKey: ['custom-roles', org] });
    // The caller may have changed their own rights.
    await qc.invalidateQueries({ queryKey: ['permissions', org] });
  };
}

export function useBindRole(org: string) {
  const after = useAfterChange(org);
  return useMutation({
    mutationFn: (body: Schemas['RoleBindingCreate']) => api<RoleBinding>('POST', `/orgs/${org}/role-bindings`, body),
    onSettled: after,
  });
}

export function useUnbindRole(org: string) {
  const after = useAfterChange(org);
  return useMutation({
    mutationFn: (binding: string) => api<undefined>('DELETE', `/orgs/${org}/role-bindings/${binding}`),
    onSettled: after,
  });
}

export interface HeldRole {
  ref: RoleRef;
  /** The binding, when given to the user themselves. */
  direct?: RoleBinding;
  /** The active groups it comes through. */
  via: Group[];
}

/** The roles a user holds, directly or through an active group: built-in ones strongest first, then custom ones. */
export function rolesOfUser(
  user: string,
  bindings: readonly RoleBinding[],
  groups: readonly Group[],
  byGroup: Map<string, GroupMembership[]>,
  customs: readonly CustomRole[] = [],
): HeldRole[] {
  const mine = new Set(groups.filter((g) => g.status === 'active' && (byGroup.get(g.id) ?? []).some((m) => m.user_id === user)).map((g) => g.id));
  const byId = new Map(groups.map((g) => [g.id, g]));
  return roleRefs(customs)
    .map((ref) => {
      const direct = bindings.find((b) => bindingKey(b) === ref.key && b.user_id === user);
      const via = bindings
        .filter((b) => bindingKey(b) === ref.key && b.group_id !== undefined && mine.has(b.group_id))
        .map((b) => byId.get(b.group_id ?? ''))
        .filter((g): g is Group => g !== undefined);
      return { ref, ...(direct ? { direct } : {}), via };
    })
    .filter((h) => h.direct !== undefined || h.via.length > 0);
}

/** The roles bound to a group itself. */
export function rolesOfGroup(group: string, bindings: readonly RoleBinding[]): RoleBinding[] {
  return bindings.filter((b) => b.group_id === group);
}

/**
 * A role's name. Administrator and auditor reach the whole installation in
 * the system organization and say so; roles by function never do.
 */
export function roleLabel(role: Role, system: boolean): Key {
  if (system && role === 'org_admin') return 'role.installAdmin';
  if (system && role === 'org_auditor') return 'role.installAuditor';
  return `role.${role}`;
}

/** What a role allows, in one line. */
export function roleHint(role: Role, system: boolean): Key {
  if (system && role === 'org_admin') return 'role.installAdmin.hint';
  if (system && role === 'org_auditor') return 'role.installAuditor.hint';
  return `role.${role}.hint`;
}
