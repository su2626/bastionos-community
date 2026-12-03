// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

/*
 * LDAP and Active Directory synchronization (ADR-0029): directories of the
 * organization, their runs, and their groups mapped to BastionOS groups.
 */

export type Directory = Schemas['Directory'];
export type DirectoryCreate = Schemas['DirectoryCreate'];
export type DirectoryUpdate = Schemas['DirectoryUpdate'];
export type DirectoryFlavor = Schemas['DirectoryFlavor'];
export type DirectorySync = Schemas['DirectorySync'];
export type DirectoryCounts = Schemas['DirectoryCounts'];
export type DirectoryGroup = Schemas['DirectoryGroup'];
export type DirectoryTest = Schemas['DirectoryTest'];
export type DirectoryDeletion = Schemas['DirectoryDeletion'];

/** Filters and attribute names a flavor takes when left empty: same values as the server. */
export const FLAVOR_DEFAULTS: Record<DirectoryFlavor, Required<Pick<DirectoryCreate,
  'user_filter' | 'group_filter' | 'id_attribute' | 'username_attribute' | 'display_name_attribute' | 'email_attribute' | 'group_name_attribute' | 'member_attribute'>>> = {
  active_directory: {
    user_filter: '(&(objectCategory=person)(objectClass=user))',
    group_filter: '(objectClass=group)',
    id_attribute: 'objectGUID',
    username_attribute: 'sAMAccountName',
    display_name_attribute: 'displayName',
    email_attribute: 'mail',
    group_name_attribute: 'cn',
    member_attribute: 'member',
  },
  openldap: {
    user_filter: '(objectClass=inetOrgPerson)',
    group_filter: '(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))',
    id_attribute: 'entryUUID',
    username_attribute: 'uid',
    display_name_attribute: 'cn',
    email_attribute: 'mail',
    group_name_attribute: 'cn',
    member_attribute: 'member',
  },
};

/** The schedules offered, in minutes; 0 runs only on demand. */
export const INTERVALS = [0, 15, 30, 60, 240, 1440] as const;

const key = (org: string) => ['directories', org] as const;

export function useDirectories(org: string, enabled = true) {
  return useQuery({
    queryKey: key(org),
    queryFn: ({ signal }) => api<Schemas['DirectoryList']>('GET', `/orgs/${org}/directories`, undefined, signal),
    enabled,
  });
}

function useInvalidate(org: string) {
  const qc = useQueryClient();
  return () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: key(org) }),
      // A run creates users and groups and changes memberships.
      qc.invalidateQueries({ queryKey: ['members', org] }),
      qc.invalidateQueries({ queryKey: ['groups', org] }),
    ]);
}

/**
 * Creates a directory, then stores its bind password. `made` hears of the
 * directory as soon as it exists, so that a retry after a vault failure
 * passes it as `existing` and only stores the password.
 */
export function useNewDirectory(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: async ({ body, password, existing, made }: { body: DirectoryCreate; password: string; existing?: string | undefined; made?: (id: string) => void }) => {
      const id = existing ?? (await api<Directory>('POST', `/orgs/${org}/directories`, body)).id;
      made?.(id);
      if (password) await api<undefined>('PUT', `/orgs/${org}/directories/${id}/bind-secret`, { password });
      return id;
    },
    gcTime: 0,
    onSettled: invalidate,
  });
}

export function useUpdateDirectory(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: DirectoryUpdate }) => api<Directory>('PATCH', `/orgs/${org}/directories/${id}`, body),
    onSuccess: invalidate,
  });
}

/**
 * Deletes a directory (ADR-0115): one that never ran is removed; one that
 * ran is retired, its users disabled and its history kept.
 */
export function useDeleteDirectory(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (id: string) => api<DirectoryDeletion>('DELETE', `/orgs/${org}/directories/${id}`),
    onSuccess: invalidate,
  });
}

/** Stores the bind password: write-only, dropped from the cache with the form. */
export function useSetBindSecret(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, password }: { id: string; password: string }) =>
      api<undefined>('PUT', `/orgs/${org}/directories/${id}/bind-secret`, { password }),
    gcTime: 0,
    onSuccess: invalidate,
  });
}

/** Binds and counts what the scope finds; changes nothing. */
export function useTestDirectory(org: string) {
  return useMutation({
    mutationFn: (id: string) => api<DirectoryTest>('POST', `/orgs/${org}/directories/${id}/test`),
  });
}

/** Runs a synchronization, or previews it with dry_run. */
export function useRunSync(org: string) {
  const qc = useQueryClient();
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, ...body }: Schemas['DirectorySyncRequest'] & { id: string }) =>
      api<DirectorySync>('POST', `/orgs/${org}/directories/${id}/syncs`, body),
    onSettled: async (run) => {
      await invalidate();
      // A failed run refreshes its own lists too: it is recorded as well.
      await qc.invalidateQueries({ queryKey: ['directory', org] });
      return run;
    },
  });
}

/** One page of a directory's runs, newest first. */
export function useSyncs(org: string, dir: string, cursor: string | undefined) {
  return useQuery({
    queryKey: ['directory', org, dir, 'syncs', cursor ?? ''],
    queryFn: ({ signal }) =>
      api<Schemas['DirectorySyncPage']>('GET', `/orgs/${org}/directories/${dir}/syncs${query({ limit: 20, cursor })}`, undefined, signal),
    placeholderData: keepPreviousData,
  });
}

export interface GroupFilter {
  q?: string;
  unmapped?: boolean;
  cursor?: string;
}

/** One page of a directory's groups, searched on the server. */
export function useDirectoryGroups(org: string, dir: string, f: GroupFilter) {
  return useQuery({
    queryKey: ['directory', org, dir, 'groups', f],
    queryFn: ({ signal }) =>
      api<Schemas['DirectoryGroupPage']>(
        'GET',
        `/orgs/${org}/directories/${dir}/groups${query({ q: f.q, unmapped: f.unmapped ? 'true' : undefined, cursor: f.cursor, limit: 50 })}`,
        undefined,
        signal,
      ),
    placeholderData: keepPreviousData,
  });
}

/** Maps a directory group to a BastionOS group, or unmaps it (group undefined). */
export function useMapGroup(org: string, dir: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, group }: { id: string; group: string | undefined }) =>
      api<DirectoryGroup>('PUT', `/orgs/${org}/directories/${dir}/groups/${id}`, group ? { group_id: group } : {}),
    onSuccess: () =>
      Promise.all([
        qc.invalidateQueries({ queryKey: ['directory', org, dir, 'groups'] }),
        qc.invalidateQueries({ queryKey: ['groups', org] }),
      ]),
  });
}

/** Splits "CODE: message" as the server records it. */
export function splitFailure(s: string): { code: string; message: string } {
  const i = s.indexOf(': ');
  return i < 0 ? { code: s, message: '' } : { code: s.slice(0, i), message: s.slice(i + 2) };
}

/** A guard stopped the run: it may be forced. */
export function guarded(error: string): boolean {
  const { code } = splitFailure(error);
  return code === 'MASS_DISABLE' || code === 'EMPTY_RESULT';
}

/** The fields of a directory, as the form edits them. */
export interface Fields {
  name: string;
  flavor: DirectoryFlavor;
  url: string;
  /** Fallback servers, one per line (LDAP high availability). */
  fallback_urls: string;
  start_tls: boolean;
  ca_pem: string;
  bind_dn: string;
  user_base_dn: string;
  user_filter: string;
  group_base_dn: string;
  group_filter: string;
  id_attribute: string;
  username_attribute: string;
  display_name_attribute: string;
  email_attribute: string;
  group_name_attribute: string;
  member_attribute: string;
  create_groups: boolean;
  sync_interval_minutes: number;
}

/** The fallback servers of the form's text: one per line or space, trimmed, empty ones left out. */
export function fallbackList(s: string): string[] {
  return s.split(/\s+/).filter((u) => u !== '');
}

/** The creation body: empty optional fields take the flavor's defaults on the server. */
export function createBody(f: Fields): DirectoryCreate {
  const opt = (k: keyof Fields) => {
    const v = f[k];
    return typeof v === 'string' && v.trim() ? { [k]: v.trim() } : {};
  };
  const ldap = f.url.trim().toLowerCase().startsWith('ldap://');
  return {
    name: f.name.trim(),
    flavor: f.flavor,
    url: f.url.trim(),
    bind_dn: f.bind_dn.trim(),
    user_base_dn: f.user_base_dn.trim(),
    start_tls: ldap,
    ...(fallbackList(f.fallback_urls).length > 0 ? { fallback_urls: fallbackList(f.fallback_urls) } : {}),
    create_groups: f.create_groups,
    sync_interval_minutes: f.sync_interval_minutes,
    ...(f.ca_pem.trim() ? { ca_pem: f.ca_pem.trim() + '\n' } : {}),
    ...opt('user_filter'),
    ...opt('group_base_dn'),
    ...opt('group_filter'),
    ...opt('id_attribute'),
    ...opt('username_attribute'),
    ...opt('display_name_attribute'),
    ...opt('email_attribute'),
    ...opt('group_name_attribute'),
    ...opt('member_attribute'),
  };
}

/** The update body: every setting, the flavor excepted (it cannot change). */
export function updateBody(f: Fields): DirectoryUpdate {
  return {
    name: f.name.trim(),
    url: f.url.trim(),
    fallback_urls: fallbackList(f.fallback_urls),
    start_tls: f.url.trim().toLowerCase().startsWith('ldap://'),
    ca_pem: f.ca_pem.trim() ? f.ca_pem.trim() + '\n' : '',
    bind_dn: f.bind_dn.trim(),
    user_base_dn: f.user_base_dn.trim(),
    user_filter: f.user_filter.trim(),
    // Left empty, the group base is the user base, as at creation.
    group_base_dn: f.group_base_dn.trim() || f.user_base_dn.trim(),
    group_filter: f.group_filter.trim(),
    id_attribute: f.id_attribute.trim(),
    username_attribute: f.username_attribute.trim(),
    display_name_attribute: f.display_name_attribute.trim(),
    email_attribute: f.email_attribute.trim(),
    group_name_attribute: f.group_name_attribute.trim(),
    member_attribute: f.member_attribute.trim(),
    create_groups: f.create_groups,
    sync_interval_minutes: f.sync_interval_minutes,
  };
}
