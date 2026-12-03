// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Platform } from './inventory';

/** Ports by protocol name; a protocol is enabled when it has an entry. */
export type Ports = Record<string, string>;

/** The platform's default protocols with their default ports. */
export function defaultPorts(p: Platform | undefined): Ports {
  if (!p) return {};
  return Object.fromEntries(p.protocols.filter((x) => p.default_protocols.includes(x.name)).map((x) => [x.name, String(x.port)]));
}

/** On a change of platform: what the new one accepts, else its defaults. */
export function portsFor(next: Platform, ports: Ports): Ports {
  const kept = Object.fromEntries(Object.entries(ports).filter(([n]) => next.protocols.some((p) => p.name === n)));
  return Object.keys(kept).length > 0 ? kept : defaultPorts(next);
}

/** The enabled protocols with their ports, as the API takes them. */
export function protocolsOf(p: Platform | undefined, ports: Ports): { name: string; port: number }[] {
  return (p?.protocols ?? []).filter((x) => ports[x.name] !== undefined).map((x) => ({ name: x.name, port: Number(ports[x.name]) }));
}
