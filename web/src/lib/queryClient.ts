// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { MutationCache, QueryCache, QueryClient } from '@tanstack/react-query';
import { ApiError } from './http';
import { noteSessionEnded } from './session';

/** The application's query client; the tests use the same one. */
export function createQueryClient(): QueryClient {
  // A request answered 401 means the session ended (expiry, sign-out
  // elsewhere, lockout): forget it, and the router sends the user to the
  // sign-in page.
  // A 403 MFA_REQUIRED means the session now needs a second factor (a role
  // granted meanwhile): read the session again, and the router sends the
  // user to the second step.
  const onError = (err: unknown) => {
    if (!(err instanceof ApiError)) return;
    // A wrong second-factor code is a 401 too, but the session lives on.
    if (err.status === 401 && err.code !== 'INVALID_CODE') {
      noteSessionEnded(client);
      client.setQueryData(['session'], null);
    } else if (err.status === 403 && err.code === 'MFA_REQUIRED') void client.invalidateQueries({ queryKey: ['session'] });
  };
  const client: QueryClient = new QueryClient({
    queryCache: new QueryCache({ onError }),
    mutationCache: new MutationCache({ onError }),
    defaultOptions: {
      queries: {
        // Client errors (403, 404…) are answers, not glitches: no retry.
        retry: (count, err) => !(err instanceof ApiError && err.status < 500) && count < 2,
        refetchOnWindowFocus: false,
      },
    },
  });
  return client;
}
