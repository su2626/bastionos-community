// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation } from '@tanstack/react-query';
import { useStored } from './access';
import { api, type Schemas } from './http';

/*
 * The BastionOS client (ADR-0130): a program installed on the user's
 * computer that opens accounts in the user's own software (PuTTY, mstsc,
 * WinSCP, DBeaver…) through the bastion. The console asks for a launch
 * code, single use and valid a minute, and opens it in a bastionos:// link;
 * the client checks that the bastion is one it was set up for, redeems the
 * code there and starts the program chosen for the kind. Inside the client
 * (the console embedded in its window) the same link is caught by the
 * client itself.
 */

export type LaunchKind = Schemas['LaunchKind'];
export type LaunchCode = Schemas['LaunchCode'];

/** The mark the BastionOS client may add to its window's user agent. */
export const CLIENT_MARK = 'BastionOSClient/';

/**
 * Whether the console runs inside the BastionOS client, which sets
 * window.bastionosClient before the page loads (it gives the page nothing
 * else: no bridge to the computer).
 */
export function inClient(ua: string = navigator.userAgent, w: unknown = window): boolean {
  return ua.includes(CLIENT_MARK) || (w as { bastionosClient?: unknown }).bastionosClient === true;
}

/** The link that hands code to the client, for the bastion at host (host[:port] of the console). */
export function launchURL(host: string, code: string): string {
  return `bastionos://launch?${new URLSearchParams({ bastion: host, code }).toString()}`;
}

/** Whether the workspace offers « My software »: always inside the client, by choice in a browser. */
export function useLauncherChoice() {
  const [chosen, set] = useStored<boolean>('bastionos.launcher', false);
  return { enabled: inClient() || chosen, chosen, inClient: inClient(), set };
}

/** Asks for a launch code and opens it in the client. */
export function useLaunch(org: string) {
  return useMutation({
    mutationFn: async ({ asset, account, kind }: { asset: string; account: string; kind: LaunchKind }): Promise<LaunchCode> => {
      const l = await api<LaunchCode>('POST', `/orgs/${org}/launch-codes`, { asset, account, kind });
      window.location.href = launchURL(window.location.host, l.code);
      return l;
    },
    // The code is single use: not kept in the mutation cache.
    gcTime: 0,
  });
}
