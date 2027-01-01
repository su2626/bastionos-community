// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { createContext, useContext } from 'react';
import { api, ApiError, setCsrfToken, type Schemas } from './http';

export type SessionInfo = Schemas['SessionInfo'];
export type Organization = Schemas['Organization'];
export type Preferences = Schemas['Preferences'];

const ENDED = ['session-ended'];

/** Notes that the server closed a session that was open here, for the sign-in page to say so. */
export function noteSessionEnded(qc: QueryClient) {
  if (qc.getQueryData<SessionInfo | null>(['session'])) qc.setQueryData(ENDED, true);
}

/** Whether the visitor is on the sign-in page because the server closed their session. */
export function useSessionEnded(): boolean {
  return useQuery({ queryKey: ENDED, queryFn: () => false, enabled: false, initialData: false }).data;
}

/** The current session, or null when signed out. */
export function useSessionQuery() {
  const qc = useQueryClient();
  return useQuery({
    queryKey: ['session'],
    queryFn: async ({ signal }) => {
      try {
        const s = await api<SessionInfo>('GET', '/auth/session', undefined, signal);
        setCsrfToken(s.csrf_token);
        return s;
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) {
          noteSessionEnded(qc);
          return null;
        }
        throw e;
      }
    },
    staleTime: 60_000,
    retry: false,
  });
}

/**
 * Forgets every cached answer but the session, then sets the session. The
 * session query is kept, not cleared, so that every component watching it
 * sees the change, including those that did not start the request.
 */
export function replaceSession(qc: QueryClient, s: SessionInfo | null) {
  qc.removeQueries({ predicate: (q) => q.queryKey[0] !== 'session' && q.queryKey[0] !== ENDED[0] });
  // Signing in or out is the user's own doing: nothing left to explain.
  qc.setQueryData(ENDED, false);
  qc.setQueryData(['session'], s);
}

export function useLogin() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { username: string; password: string }) => api<SessionInfo>('POST', '/auth/login', body),
    onSuccess: (s) => {
      setCsrfToken(s.csrf_token);
      replaceSession(qc, s);
    },
  });
}

/**
 * What this browser remembers of the work done, by key prefix: the assets
 * and accounts opened last, with their names. Choices that are not a trace
 * of activity (language, organization, layout, favourites) are kept.
 */
const ACTIVITY_PREFIXES = ['bastionos.work.recent.', 'bastionos.work.accounts.', 'bastionos.terminal.recent.'];

/** Removes the traces of activity from this browser's storage, at sign-out. */
export function forgetActivity() {
  try {
    const keys = Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i) ?? '');
    for (const k of keys) {
      if (ACTIVITY_PREFIXES.some((p) => k.startsWith(p))) localStorage.removeItem(k);
    }
  } catch {
    // Without storage there is nothing to forget.
  }
}

export function useLogout() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api<undefined>('POST', '/auth/logout'),
    onSettled: () => {
      setCsrfToken('');
      forgetActivity();
      replaceSession(qc, null);
    },
  });
}

/** Saves preferences, applying them at once and rolling back on failure. */
export function useUpdatePreferences() {
  const qc = useQueryClient();
  return useMutation({
    mutationKey: ['preferences'],
    // One save at a time, in order: each answer holds every preference, so
    // overlapping saves could let an older answer undo a newer change.
    scope: { id: 'preferences' },
    mutationFn: (up: Partial<Preferences>) => api<Preferences>('PATCH', '/me/preferences', up),
    onMutate: (up) => {
      const before = qc.getQueryData<SessionInfo | null>(['session']);
      if (before) qc.setQueryData(['session'], { ...before, preferences: { ...before.preferences, ...up } });
      return { before };
    },
    onError: (_e, _up, ctx) => {
      // Roll back only the preferences, and only of a session that is still
      // there: a 401 has already forgotten it and must stay forgotten.
      const cur = qc.getQueryData<SessionInfo | null>(['session']);
      if (cur && ctx?.before) qc.setQueryData(['session'], { ...cur, preferences: ctx.before.preferences });
      // A queued save took its snapshot before this one failed, so the
      // rollbacks alone can leave unsaved values: once the queue is empty,
      // read the saved preferences back.
      if (qc.isMutating({ mutationKey: ['preferences'] }) <= 1) void qc.invalidateQueries({ queryKey: ['session'] });
    },
    onSuccess: (prefs) => {
      // A later save is queued: its answer will be newer, and applying this
      // one now would briefly undo its optimistic change.
      if (qc.isMutating({ mutationKey: ['preferences'] }) > 1) return;
      const s = qc.getQueryData<SessionInfo | null>(['session']);
      if (s) qc.setQueryData(['session'], { ...s, preferences: prefs });
    },
  });
}

export interface SessionContextValue {
  session: SessionInfo;
  /** Organizations the caller can choose from. */
  orgs: readonly Organization[];
  org: Organization | undefined;
  setOrg: (id: string) => void;
  permissions: ReadonlySet<string>;
  permissionsLoading: boolean;
}

export const SessionContext = createContext<SessionContextValue | null>(null);

export function useSession(): SessionContextValue {
  const v = useContext(SessionContext);
  if (!v) throw new Error('useSession outside SessionProvider');
  return v;
}

/**
 * Whether the caller may open the console: they hold a right beyond seeing
 * their organization. A custom role (ADR-0045) may give one part only, the
 * audit log or the groups, without the inventory.
 */
export function useIsAdmin(): boolean {
  const { permissions } = useSession();
  return [...permissions].some((p) => p !== 'organization:read');
}

/** Whether the caller may read the inventory: the dashboard and the asset pages. */
export function useReadsInventory(): boolean {
  const { permissions } = useSession();
  return permissions.has('assets:read') || permissions.has('installation:organizations:read');
}
