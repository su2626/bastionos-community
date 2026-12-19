// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQueries, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import { useGroups, useMembers } from './policies';

export type User = Schemas['User'];
export type Group = Schemas['Group'];
export type GroupMembership = Schemas['GroupMembership'];

export { useGroups, useMembers };

/**
 * The memberships of every group, fetched group by group: the console
 * shows "groups of a user" and "members of a group" from the same data.
 */
export function useAllMemberships(org: string, groups: readonly Group[]) {
  const results = useQueries({
    queries: groups.map((g) => ({
      queryKey: ['groups', org, g.id, 'members'],
      queryFn: ({ signal }: { signal: AbortSignal }) =>
        api<Schemas['GroupMembershipList']>('GET', `/orgs/${org}/groups/${g.id}/members`, undefined, signal),
    })),
  });
  const byGroup = new Map<string, GroupMembership[]>();
  groups.forEach((g, i) => {
    byGroup.set(g.id, results[i]?.data?.items ?? []);
  });
  return { byGroup, pending: results.some((r) => r.isPending) };
}

/** The groups a user is in, by group: manual and directory memberships alike. */
export function groupsOf(user: string, groups: readonly Group[], byGroup: Map<string, GroupMembership[]>): Group[] {
  return groups.filter((g) => (byGroup.get(g.id) ?? []).some((m) => m.user_id === user));
}

/** Whether a user is a manual member of a group (only those can be removed here). */
export function manualMember(user: string, group: string, byGroup: Map<string, GroupMembership[]>): boolean {
  return (byGroup.get(group) ?? []).some((m) => m.user_id === user && m.source === 'manual');
}

function useInvalidate(org: string) {
  const qc = useQueryClient();
  return (what: 'members' | 'groups') => qc.invalidateQueries({ queryKey: [what, org] });
}

/** Creates a member, then sets the initial password when one is given. */
export function useCreateMember(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: async ({ body, password }: { body: Schemas['MemberCreate']; password: string }) => {
      const u = await api<User>('POST', `/orgs/${org}/members`, body);
      if (password) await api<undefined>('PUT', `/orgs/${org}/members/${u.id}/password`, { password });
      return u;
    },
    onSettled: () => invalidate('members'),
  });
}

export function useSetPassword(org: string) {
  return useMutation({
    mutationFn: ({ user, password }: { user: string; password: string }) =>
      api<undefined>('PUT', `/orgs/${org}/members/${user}/password`, { password }),
  });
}

/** Marks a member external, or internal again (ADR-0043). */
export function useSetExternal(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ user, external }: { user: string; external: boolean }) =>
      api<User>('PUT', `/orgs/${org}/members/${user}/external`, { external }),
    onSettled: () => invalidate('members'),
  });
}

export function useRemoveMember(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (user: string) => api<undefined>('DELETE', `/orgs/${org}/members/${user}`),
    onSettled: async () => {
      await invalidate('members');
      await invalidate('groups');
    },
  });
}

export function useCreateGroup(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (body: Schemas['GroupCreate']) => api<Group>('POST', `/orgs/${org}/groups`, body),
    onSettled: () => invalidate('groups'),
  });
}

export function useUpdateGroup(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: Schemas['GroupUpdate'] }) => api<Group>('PATCH', `/orgs/${org}/groups/${id}`, body),
    onSettled: () => invalidate('groups'),
  });
}

/** Adds (on) or removes (off) a manual membership. */
export function useGroupMember(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ group, user, on }: { group: string; user: string; on: boolean }) =>
      api<undefined>(on ? 'PUT' : 'DELETE', `/orgs/${org}/groups/${group}/members/${user}`),
    onSettled: async (_d, _e, v) => {
      // A group may carry access rules: the member's effective access changes with it.
      await Promise.all([
        qc.invalidateQueries({ queryKey: ['groups', org, v.group, 'members'] }),
        qc.invalidateQueries({ queryKey: ['member-access', org, v.user] }),
      ]);
    },
  });
}
