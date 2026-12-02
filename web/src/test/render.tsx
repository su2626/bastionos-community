// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 Lefeuvre IT Systems

import { QueryClientProvider } from '@tanstack/react-query';
import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import { App } from '../App';
import { createQueryClient } from '../lib/queryClient';

/** Renders the whole application at path with a fresh query client, set up as in production. */
export function renderApp(path: string) {
  const client = createQueryClient();
  return {
    client,
    ...render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
    ),
  };
}
