// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Key } from './messages';

/*
 * The rights of a role laid out as a grid (ADR-0045): one line per part of
 * the console, a column to see it, a column to change it, and the actions
 * that are neither. The server's permissions stay the unit; this only
 * decides where each one is shown.
 */

export interface RightsLine {
  title: Key;
  read?: string;
  write?: string;
  more?: string[];
}

export interface RightsBlock {
  title: Key;
  lines: RightsLine[];
}

export const RIGHTS: RightsBlock[] = [
  {
    title: 'roles.g.inventory',
    lines: [
      { title: 'roles.d.assets', read: 'assets:read', write: 'assets:write', more: ['assets:disable', 'assets:delete', 'history:erase'] },
      { title: 'roles.d.accounts', read: 'accounts:read', write: 'accounts:write', more: ['secrets:write', 'secrets:export'] },
    ],
  },
  {
    title: 'roles.g.identities',
    lines: [
      { title: 'roles.d.members', read: 'members:read', write: 'members:write' },
      { title: 'roles.d.groups', read: 'groups:read', write: 'groups:write' },
      { title: 'roles.d.roles', read: 'roles:read', write: 'roles:write' },
      { title: 'roles.d.directories', read: 'directories:read', write: 'directories:write' },
      { title: 'roles.d.providers', read: 'identity_providers:read', write: 'identity_providers:write' },
    ],
  },
  {
    title: 'roles.g.access',
    lines: [
      { title: 'roles.d.policies', read: 'policies:read', write: 'policies:write' },
      { title: 'roles.d.requests', read: 'access_requests:read', write: 'access_requests:configure' },
    ],
  },
  {
    title: 'roles.g.sessions',
    lines: [
      { title: 'roles.d.sessions', read: 'sessions:read', more: ['sessions:monitor', 'sessions:terminate'] },
      { title: 'roles.d.recordings', read: 'recordings:read', more: ['recordings:export'] },
    ],
  },
  {
    title: 'roles.g.audit',
    lines: [
      { title: 'roles.d.audit', read: 'audit:read' },
      { title: 'roles.d.compliance', read: 'compliance:read', write: 'compliance:manage' },
      { title: 'roles.d.security', read: 'security:read', write: 'security:manage' },
    ],
  },
  {
    title: 'roles.g.org',
    lines: [
      { title: 'roles.d.org', write: 'organization:update' },
      { title: 'roles.d.panic', more: ['panic:freeze', 'panic:lift'] },
    ],
  },
];

/** Every permission a line shows. */
export function permsOfLine(l: RightsLine): string[] {
  return [l.read, l.write, ...(l.more ?? [])].filter((p): p is string => p !== undefined);
}

/** Permissions the grid does not place: shown under "other", so none is ever hidden. */
export function unplaced(perms: readonly string[]): string[] {
  const placed = new Set(RIGHTS.flatMap((b) => b.lines.flatMap(permsOfLine)));
  return perms.filter((p) => !placed.has(p) && p !== 'organization:read');
}

/** A right that is useless without a read: ticking it ticks the read, as the server does. */
export const IMPLIED: Record<string, string> = {
  'members:write': 'members:read',
  'groups:write': 'groups:read',
  'assets:write': 'assets:read',
  'assets:disable': 'assets:read',
  'assets:delete': 'assets:read',
  'history:erase': 'assets:delete',
  'accounts:write': 'accounts:read',
  'secrets:write': 'accounts:read',
  'secrets:export': 'accounts:read',
  'policies:write': 'policies:read',
  'sessions:terminate': 'sessions:read',
  'sessions:monitor': 'sessions:read',
  'recordings:read': 'sessions:read',
  'recordings:export': 'recordings:read',
  'access_requests:configure': 'access_requests:read',
  'compliance:manage': 'compliance:read',
  'security:manage': 'security:read',
};
