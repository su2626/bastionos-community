// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, fetchAll, type Schemas } from './http';

/*
 * Organizations of the installation (ADR-0004): created, renamed, disabled
 * and re-enabled by installation administrators. Users are global: one
 * account is a member of as many organizations as needed, with its own
 * role in each.
 */

export type Organization = Schemas['Organization'];
export type UserOrganization = Schemas['UserOrganization'];

/** Every organization the caller may see (all of them for installation administrators). */
export function useAllOrganizations(enabled = true) {
  return useQuery({
    queryKey: ['organizations', 'all'],
    queryFn: ({ signal }) => fetchAll<Organization>('/orgs?limit=500', signal),
    enabled,
  });
}

function useAfterOrgChange() {
  const qc = useQueryClient();
  // The organization selector reads ['organizations'] too.
  return () => qc.invalidateQueries({ queryKey: ['organizations'] });
}

export function useCreateOrganization() {
  const after = useAfterOrgChange();
  return useMutation({
    mutationFn: (body: Schemas['OrganizationCreate']) =>
      api<Organization>('POST', '/orgs', body),
    onSettled: after,
  });
}

export function useUpdateOrganization() {
  const after = useAfterOrgChange();
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: Schemas['OrganizationUpdate'] }) => api<Organization>('PATCH', `/orgs/${id}`, body),
    onSettled: after,
  });
}

/** Users of the whole installation whose name or e-mail contains q, 30 at a time. */
export function useUserSearch(q: string, enabled = true) {
  return useQuery({
    queryKey: ['users', 'search', q],
    queryFn: ({ signal }) => api<Schemas['UserPage']>('GET', `/users?limit=30&status=active${q ? `&q=${encodeURIComponent(q)}` : ''}`, undefined, signal),
    placeholderData: keepPreviousData,
    enabled,
  });
}

/** The organizations of a user, with their roles in each. */
export function useUserOrganizations(user: string, enabled = true) {
  return useQuery({
    queryKey: ['users', user, 'organizations'],
    queryFn: ({ signal }) => api<Schemas['UserOrganizationList']>('GET', `/users/${user}/organizations`, undefined, signal),
    enabled: enabled && user !== '',
  });
}

/** Adds an existing user to an organization, then gives the role chosen. */
export function useAddExistingMember(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async ({ user, role }: { user: string; role?: { role: Schemas['Role'] } | { custom_role_id: string } }) => {
      await api<undefined>('PUT', `/orgs/${org}/members/${user}`);
      if (role) await api<Schemas['RoleBinding']>('POST', `/orgs/${org}/role-bindings`, { ...role, user_id: user });
    },
    onSettled: async (_d, _e, v) => {
      await qc.invalidateQueries({ queryKey: ['members', org] });
      await qc.invalidateQueries({ queryKey: ['role-bindings', org] });
      await qc.invalidateQueries({ queryKey: ['custom-roles', org] });
      await qc.invalidateQueries({ queryKey: ['users', v.user, 'organizations'] });
    },
  });
}
