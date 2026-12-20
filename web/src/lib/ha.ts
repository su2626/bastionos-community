// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import { useSession } from './session';

// High availability (ADR-0143, ADR-0144): the hosts of the installation and
// joining a new one with a token, a pairing code and an acceptance.

export type HAState = Schemas['HAState'];
export type HAJoin = Schemas['HAJoin'];
export type HAJoinToken = Schemas['HAJoinToken'];
export type HAVip = Schemas['HAVip'];

export const HA_PERMISSION = 'installation:ha:manage';

const KEY = ['installation', 'ha'];

export function useHA() {
  const { permissions } = useSession();
  return useQuery({
    queryKey: KEY,
    queryFn: ({ signal }) => api<HAState>('GET', '/installation/ha', undefined, signal),
    enabled: permissions.has(HA_PERMISSION),
    // A joining host waits for the acceptance: its code shows quickly.
    refetchInterval: 5_000,
  });
}

function useInvalidate() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: KEY });
}

export function useCreateJoinToken() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (body: Schemas['HAJoinTokenRequest']) => api<HAJoinToken>('POST', '/installation/ha/join-tokens', body),
    onSuccess: invalidate,
  });
}

export function useAcceptJoin() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ id, code }: { id: string; code: string }) => api<null>('POST', `/installation/ha/joins/${id}/accept`, { code }),
    onSettled: invalidate,
  });
}

export function useRefuseJoin() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (id: string) => api<null>('DELETE', `/installation/ha/joins/${id}`),
    onSettled: invalidate,
  });
}

export function useRemoveNode() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: ({ name, code }: { name: string; code: string }) =>
      api<null>('DELETE', `/installation/ha/nodes/${encodeURIComponent(name)}`, { code }),
    onSettled: invalidate,
  });
}

// The virtual IP and the failover on demand (ADR-0145).

export function useSetVip() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (body: Schemas['HAVipChange']) => api<HAVip>('PUT', '/installation/ha/vip', body),
    onSettled: invalidate,
  });
}

export function useClearVip() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (code: string) => api<null>('DELETE', '/installation/ha/vip', { code }),
    onSettled: invalidate,
  });
}

export function useFailover() {
  const invalidate = useInvalidate();
  return useMutation({
    mutationFn: (code: string) => api<null>('POST', '/installation/ha/failover', { code }),
    onSettled: invalidate,
  });
}

/** An IPv4 address, and one with its prefix. */
export const IPV4 = /^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/;
export const CIDR = /^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)\/([89]|[12]\d|3[0-2])$/;
export const IFACE = /^[A-Za-z0-9_.:-]{1,15}$/;

/** A host name as BASTION_NODE takes it. */
export const NODE = /^[a-z0-9][a-z0-9.-]{0,62}$/;
