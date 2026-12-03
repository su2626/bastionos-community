// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Entry of the browser-only demo (vite build --mode demo, served under
// /demo/ by the website): the real console, with its control plane and
// gateways simulated in the page (server.ts, ws.ts).
import { installFetch } from './server';
import { installWebSocket } from './ws';

installFetch();
installWebSocket();

const { boot } = await import('./boot');
boot();
