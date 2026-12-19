// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * API tokens (EP-IAM-07, ADR-0141): a user's tokens to call the API
 * without a browser, each limited to a ready-made scope or to chosen
 * permissions, never beyond the user's own rights.
 */

export type ApiToken = Schemas['ApiToken'];
export type ApiTokenCreate = Schemas['ApiTokenCreate'];
export type ApiTokenCreated = Schemas['ApiTokenCreated'];
export type ApiTokenPresets = Schemas['ApiTokenPresets'];

const MINE = ['api-tokens', 'mine'] as const;
const ALL = ['api-tokens', 'all'] as const;

/** The ready-made scopes, in the order the console shows them. */
export function useApiTokenPresets() {
  return useQuery({
    queryKey: ['api-tokens', 'presets'],
    queryFn: ({ signal }) => api<ApiTokenPresets>('GET', '/api-token-presets', undefined, signal),
    staleTime: Infinity,
  });
}

export function useMyApiTokens() {
  return useQuery({
    queryKey: MINE,
    queryFn: ({ signal }) => api<Schemas['ApiTokenList']>('GET', '/me/api-tokens', undefined, signal),
  });
}

/** Every token of the installation, for those who see the users. */
export function useAllApiTokens(enabled: boolean) {
  return useQuery({
    queryKey: ALL,
    enabled,
    queryFn: ({ signal }) => api<Schemas['ApiTokenList']>('GET', '/api-tokens', undefined, signal),
  });
}

export function useCreateApiToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: ApiTokenCreate) => api<ApiTokenCreated>('POST', '/me/api-tokens', body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['api-tokens'] }),
  });
}

/** Revokes one of the caller's tokens, or any token for an administrator. */
export function useRevokeApiToken(any: boolean) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `${any ? '/api-tokens' : '/me/api-tokens'}/${encodeURIComponent(id)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['api-tokens'] }),
  });
}

/** Lifetimes offered when creating a token, in days. */
export const LIFETIMES = [7, 30, 90, 365] as const;

/** The expiry of a token made now for days. */
export function expiryIn(days: number, now: Date = new Date()): string {
  return new Date(now.getTime() + days * 24 * 3600 * 1000).toISOString();
}

/** A curl call that shows how to use the token. */
export function curlExample(origin: string, secret: string): string {
  return `curl -H "Authorization: Bearer ${secret}" ${origin}/api/v1/orgs`;
}
