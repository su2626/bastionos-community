// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/// <reference types="vite/client" />
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/500.css';
import '@fontsource/ibm-plex-mono/600.css';
import '@fontsource/ibm-plex-mono/700.css';
import '@fontsource/barlow/400.css';
import '@fontsource/barlow/500.css';
import '@fontsource/barlow/600.css';
import { QueryClientProvider } from '@tanstack/react-query';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router';
import { App } from '../App';
import { createQueryClient } from '../lib/queryClient';
import '../theme.css';
import '../app.css';
import '../skin-classic.css';

/**
 * Links the console writes as plain anchors or window.open (the SQL
 * workbench, a terminal in a new tab) start at the site's root: under
 * /demo/ they take the demo's base first.
 */
function keepUnderBase(base: string): void {
  const within = (url: string) => (url.startsWith('/') && !url.startsWith('//') && !url.startsWith(base + '/') && url !== base ? base + url : url);
  document.addEventListener(
    'click',
    (e) => {
      const a = e.target instanceof Element ? e.target.closest('a[href]') : null;
      const href = a?.getAttribute('href');
      if (a && href) a.setAttribute('href', within(href));
    },
    true,
  );
  const open = window.open.bind(window);
  window.open = (url?: string | URL, ...rest: [string?, string?]) => open(typeof url === 'string' ? within(url) : url, ...rest);
}

export function boot(): void {
  const base = import.meta.env.BASE_URL.replace(/\/$/, '');
  keepUnderBase(base);
  const container = document.getElementById('root');
  if (!container) throw new Error('root element missing');
  createRoot(container).render(
    <StrictMode>
      <QueryClientProvider client={createQueryClient()}>
        <BrowserRouter basename={base}>
          <App />
        </BrowserRouter>
      </QueryClientProvider>
    </StrictMode>,
  );
}
