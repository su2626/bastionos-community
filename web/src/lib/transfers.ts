// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api, query, type Schemas } from './http';

export type Transfer = Schemas['Transfer'];

/** The file operations of a connection over SFTP, in the order they started (EP-SSH-03). */
export function useTransfers(org: string, connection: string, cursor?: string, limit = 100) {
  return useQuery({
    queryKey: ['transfers', org, connection, cursor, limit],
    queryFn: ({ signal }) =>
      api<Schemas['TransferPage']>(
        'GET',
        `/orgs/${org}/connections/${connection}/transfers${query({ cursor, limit })}`,
        undefined,
        signal,
      ),
    enabled: org !== '' && connection !== '',
    placeholderData: keepPreviousData,
  });
}
