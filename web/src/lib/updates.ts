// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useQuery } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import { useSession } from './session';

// A newer BastionOS release (ADR-0107). The control plane looks for it in
// the background, twice a day; the console only reads what it found, so
// the browser never reaches the Internet for this.

export type UpdateCheck = Schemas['UpdateCheck'];

/** Who sees it: those who manage the installation's license and version. */
export const UPDATE_PERMISSION = 'installation:license:read';

/** The command that installs the release, on the host of BastionOS. */
export function upgradeCommand(latest: string): string {
  return `bastionos upgrade ${latest}`;
}

export function useUpdateCheck() {
  const { permissions } = useSession();
  const can = permissions.has(UPDATE_PERMISSION);
  return useQuery({
    queryKey: ['system', 'updates'],
    queryFn: ({ signal }) => api<UpdateCheck>('GET', '/system/updates', undefined, signal),
    enabled: can,
    staleTime: 30 * 60_000,
    refetchInterval: 60 * 60_000,
    retry: false,
  });
}

/** The newer release, when there is one to tell about. */
export function useAvailableUpdate(): UpdateCheck | undefined {
  const q = useUpdateCheck();
  const d = q.data;
  return d?.status === 'available' && d.latest ? d : undefined;
}
