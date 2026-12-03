// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useQuery } from '@tanstack/react-query';
import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, fetchAll, type Schemas } from '../lib/http';
import { SessionContext, type Organization, type SessionContextValue, type SessionInfo } from '../lib/session';
import { applyUITheme } from '../lib/themes';

const ORG_KEY = 'bastionos.org';

function readStored(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStored(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage may be unavailable (private mode); the choice is then per tab.
  }
}

/**
 * Prefers the stored organization, then the first one other than the system
 * organization that the caller belongs to, then the first one other than the
 * system organization. Installation administrators see every organization,
 * members or not: opening one they do not belong to showed them nothing.
 */
function pickOrg(orgs: readonly Organization[], stored: string | null, mine: readonly Organization[] = []): Organization | undefined {
  const member = new Set(mine.map((o) => o.id));
  return (
    orgs.find((o) => o.id === stored) ??
    orgs.find((o) => !o.is_system && member.has(o.id)) ??
    orgs.find((o) => !o.is_system) ??
    orgs[0]
  );
}

export function SessionProvider({ session, children }: { session: SessionInfo; children: ReactNode }) {
  const [orgId, setOrgId] = useState(() => readStored(ORG_KEY));
  // The caller's own organizations, or every one for installation
  // administrators and auditors.
  const list = useQuery({
    queryKey: ['organizations'],
    queryFn: ({ signal }) => fetchAll<Organization>('/orgs?status=active&limit=200', signal),
    staleTime: 60_000,
  });
  const orgs = list.data?.items ?? session.organizations;
  const org = pickOrg(orgs, orgId, session.organizations);
  const perms = useQuery({
    queryKey: ['permissions', org?.id],
    queryFn: ({ signal }) => api<Schemas['PermissionList']>('GET', `/orgs/${org?.id ?? ''}/permissions`, undefined, signal),
    enabled: org !== undefined,
    staleTime: 60_000,
  });
  useEffect(() => {
    applyUITheme(session.preferences.ui_theme);
  }, [session.preferences.ui_theme]);
  const value = useMemo<SessionContextValue>(
    () => ({
      session,
      orgs,
      org,
      setOrg: (id) => {
        writeStored(ORG_KEY, id);
        setOrgId(id);
      },
      permissions: new Set(perms.data?.permissions ?? []),
      permissionsLoading: perms.isPending && org !== undefined,
    }),
    [session, orgs, org, perms.data, perms.isPending],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

