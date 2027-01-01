// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';

/*
 * Single sign-on through OpenID Connect (ADR-0031) or SAML 2.0 (ADR-0058):
 * the providers an organization configures, their client secret
 * (write-only, OpenID Connect), their group mapping, and the buttons of
 * the login page.
 */

export type IdentityProvider = Schemas['IdentityProvider'];
export type IdentityProviderCreate = Schemas['IdentityProviderCreate'];
export type IdentityProviderUpdate = Schemas['IdentityProviderUpdate'];
export type IdentityProviderTest = Schemas['IdentityProviderTest'];
export type GroupMapping = Schemas['IdentityProviderGroupMapping'];
export type LoginProvider = Schemas['LoginProviderList']['items'][number];

/** Claim names a provider takes when left empty: same values as the server. */
export const CLAIM_DEFAULTS = {
  scopes: 'openid profile email offline_access',
  username_claim: 'preferred_username',
  display_name_claim: 'name',
  email_claim: 'email',
} as const;

/** The claims a SAML provider takes when left empty: same values as the server. */
export const SAML_DEFAULTS = {
  username_claim: 'NameID',
  display_name_claim: 'displayName',
  email_claim: 'email',
} as const;

export type Protocol = 'oidc' | 'saml';

/** The codes the callback sends the browser back with (`/login?sso_error=`). */
export const SSO_ERRORS = ['SSO_FAILED', 'SSO_UNAVAILABLE', 'PROVIDER_DISABLED', 'PROVIDER_UNAVAILABLE', 'RATE_LIMITED', 'EDITION_REQUIRED',
  'SSO_USERNAME_INVALID', 'SSO_USERNAME_TAKEN', 'SSO_NOT_PROVISIONED', 'SSO_USER_DISABLED'] as const;
export type SSOError = (typeof SSO_ERRORS)[number];

export function ssoError(raw: string | null): SSOError | undefined {
  return SSO_ERRORS.find((c) => c === raw);
}

/**
 * Where a provider's button sends the browser: the control plane, which
 * redirects to the provider. The return path is checked again by the server.
 */
export function startURL(id: string, returnTo: string) {
  const back = returnTo.startsWith('/') && !returnTo.startsWith('//') && !returnTo.startsWith('/login') ? returnTo : '/';
  return `/api/v1/auth/sso/${encodeURIComponent(id)}/start?return_to=${encodeURIComponent(back)}`;
}

/** The providers the login page offers; none while single sign-on is off. */
export function useLoginProviders() {
  return useQuery({
    queryKey: ['sso', 'login-providers'],
    queryFn: ({ signal }) => api<Schemas['LoginProviderList']>('GET', '/auth/sso/providers', undefined, signal),
    staleTime: 60_000,
    retry: false,
  });
}

const key = (org: string) => ['identity-providers', org] as const;

export function useIdentityProviders(org: string, enabled = true) {
  return useQuery({
    queryKey: key(org),
    queryFn: ({ signal }) => api<Schemas['IdentityProviderList']>('GET', `/orgs/${org}/identity-providers`, undefined, signal),
    enabled,
  });
}

function useInvalidate(org: string) {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: key(org) });
}

/**
 * Creates a provider, then stores its client secret when one is given.
 * `made` hears of the provider as soon as it exists, so that a retry after
 * a vault failure passes it as `existing` and only stores the secret.
 */
export function useNewProvider(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: async ({ body, secret, existing, made }: { body: IdentityProviderCreate; secret: string; existing?: string | undefined; made?: (id: string) => void }) => {
      const id = existing ?? (await api<IdentityProvider>('POST', `/orgs/${org}/identity-providers`, body)).id;
      made?.(id);
      if (secret) await api<undefined>('PUT', `/orgs/${org}/identity-providers/${id}/client-secret`, { secret });
      return id;
    },
    gcTime: 0,
    onSettled: invalidate,
  });
}

export function useUpdateProvider(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, body }: { id: string; body: IdentityProviderUpdate }) => api<IdentityProvider>('PATCH', `/orgs/${org}/identity-providers/${id}`, body),
    onSuccess: invalidate,
  });
}

/** Deletes a provider nobody signed in through; one in use is disabled instead. */
export function useDeleteProvider(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/identity-providers/${id}`),
    onSuccess: invalidate,
  });
}

/** Stores the client secret: write-only, dropped from the cache with the form. */
export function useSetClientSecret(org: string) {
  const invalidate = useInvalidate(org);
  return useMutation({
    mutationFn: ({ id, secret }: { id: string; secret: string }) => api<undefined>('PUT', `/orgs/${org}/identity-providers/${id}/client-secret`, { secret }),
    gcTime: 0,
    onSuccess: invalidate,
  });
}

/** Reads the provider's discovery document; changes nothing. */
export function useTestProvider(org: string) {
  return useMutation({
    mutationFn: (id: string) => api<IdentityProviderTest>('POST', `/orgs/${org}/identity-providers/${id}/test`),
  });
}

const mappingsKey = (org: string, id: string) => ['identity-providers', org, id, 'group-mappings'] as const;

export function useGroupMappings(org: string, id: string) {
  return useQuery({
    queryKey: mappingsKey(org, id),
    queryFn: ({ signal }) => api<Schemas['IdentityProviderGroupMappingList']>('GET', `/orgs/${org}/identity-providers/${id}/group-mappings`, undefined, signal),
  });
}

/** Replaces the whole mapping: the server keeps exactly what is sent. */
export function useSetGroupMappings(org: string, id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (items: { value: string; group_id: string }[]) =>
      api<Schemas['IdentityProviderGroupMappingList']>('PUT', `/orgs/${org}/identity-providers/${id}/group-mappings`, { items }),
    onSuccess: (data) => {
      qc.setQueryData(mappingsKey(org, id), data);
    },
  });
}

/** The editable settings of a provider, as the form holds them. */
export type Fields = Required<Omit<IdentityProviderCreate, 'mfa' | 'protocol'>> & { mfa: 'provider' | 'local'; protocol: Protocol };

const SAML_CLAIMS = ['username_claim', 'display_name_claim', 'email_claim'] as const;

/** Empty claim fields are left out: the server applies its defaults. */
export function createBody(f: Fields): IdentityProviderCreate {
  if (f.protocol === 'saml') {
    // No issuer, client ID, secret or scopes: the metadata says it all.
    const body: IdentityProviderCreate = {
      protocol: 'saml',
      name: f.name.trim(),
      idp_metadata: f.idp_metadata.trim(),
      groups_claim: f.groups_claim.trim(),
      create_users: f.create_users,
      mfa: f.mfa,
      show_on_login: f.show_on_login,
    };
    for (const k of SAML_CLAIMS) {
      const v = f[k].trim();
      if (v) body[k] = v;
    }
    return body;
  }
  const body: IdentityProviderCreate = {
    name: f.name.trim(),
    issuer: f.issuer.trim(),
    client_id: f.client_id.trim(),
    groups_claim: f.groups_claim.trim(),
    create_users: f.create_users,
    mfa: f.mfa,
    show_on_login: f.show_on_login,
    through_relays: f.through_relays,
  };
  for (const k of ['scopes', 'username_claim', 'display_name_claim', 'email_claim'] as const) {
    const v = f[k].trim();
    if (v) body[k] = v;
  }
  return body;
}

/** An update sends every field; an emptied claim goes back to its default. */
export function updateBody(f: Fields): IdentityProviderUpdate {
  if (f.protocol === 'saml') {
    return {
      name: f.name.trim(),
      idp_metadata: f.idp_metadata.trim(),
      username_claim: f.username_claim.trim() || SAML_DEFAULTS.username_claim,
      display_name_claim: f.display_name_claim.trim() || SAML_DEFAULTS.display_name_claim,
      email_claim: f.email_claim.trim() || SAML_DEFAULTS.email_claim,
      groups_claim: f.groups_claim.trim(),
      create_users: f.create_users,
      mfa: f.mfa,
      show_on_login: f.show_on_login,
    };
  }
  return {
    name: f.name.trim(),
    issuer: f.issuer.trim(),
    client_id: f.client_id.trim(),
    scopes: f.scopes.trim() || CLAIM_DEFAULTS.scopes,
    username_claim: f.username_claim.trim() || CLAIM_DEFAULTS.username_claim,
    display_name_claim: f.display_name_claim.trim() || CLAIM_DEFAULTS.display_name_claim,
    email_claim: f.email_claim.trim() || CLAIM_DEFAULTS.email_claim,
    groups_claim: f.groups_claim.trim(),
    create_users: f.create_users,
    mfa: f.mfa,
    show_on_login: f.show_on_login,
    through_relays: f.through_relays,
  };
}

/* SCIM provisioning (ADR-0103): one token per provider, shown once. */

const scimKey = (org: string, id: string) => ['identity-providers', org, id, 'scim'] as const;

export function useSCIM(org: string, id: string) {
  return useQuery({
    queryKey: scimKey(org, id),
    queryFn: ({ signal }) => api<Schemas['IdentityProviderSCIM']>('GET', `/orgs/${org}/identity-providers/${id}/scim`, undefined, signal),
  });
}

/** Makes a new token; the answer is not cached (the token is shown once). */
export function useIssueSCIMToken(org: string, id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api<Schemas['IdentityProviderSCIMToken']>('POST', `/orgs/${org}/identity-providers/${id}/scim`),
    gcTime: 0,
    onSuccess: () => qc.invalidateQueries({ queryKey: scimKey(org, id) }),
  });
}

export function useRevokeSCIMToken(org: string, id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api<undefined>('DELETE', `/orgs/${org}/identity-providers/${id}/scim`),
    onSuccess: () => qc.invalidateQueries({ queryKey: scimKey(org, id) }),
  });
}
