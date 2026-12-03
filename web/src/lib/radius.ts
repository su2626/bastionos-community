// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * RADIUS as the second factor (ADR-0102): one setting for the whole
 * installation, by those who manage its users.
 */

export type RadiusSettings = Schemas['RadiusSettings'];
export type RadiusSettingsUpdate = Schemas['RadiusSettingsUpdate'];

/** Bounds, as the server checks them. */
export const RADIUS_MAX_SERVERS = 3;
export const RADIUS_SECRET_MIN = 16;
export const RADIUS_SECRET_MAX = 128;

const key = ['installation', 'radius'] as const;

export function useRadiusSettings(enabled = true) {
  return useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api<RadiusSettings>('GET', '/installation/radius', undefined, signal),
    enabled,
  });
}

/** Saves the settings; the secret is write-only and dropped with the form. */
export function useSetRadiusSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: RadiusSettingsUpdate) => api<RadiusSettings>('PUT', '/installation/radius', body),
    gcTime: 0,
    onSuccess: (st) => {
      qc.setQueryData(key, st);
      return qc.invalidateQueries({ queryKey: ['mfa'] });
    },
  });
}

/** The servers typed one per line (or separated by commas), without blanks. */
export function serverList(s: string): string[] {
  return s
    .split(/[\n,]/)
    .map((v) => v.trim())
    .filter((v) => v !== '');
}
