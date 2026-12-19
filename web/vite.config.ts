// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// The dev server proxies API calls to a control plane started locally or by
// Docker Compose (BASTION_CONTROLPLANE_URL overrides the default).
const controlPlane = process.env.BASTION_CONTROLPLANE_URL ?? 'http://localhost:8080';
// Web terminals go to the SSH gateway's WebSocket listener (EP-SSH-02).
const sshGateway = process.env.BASTION_SSH_GATEWAY_WEB_URL ?? 'http://localhost:8090';
// The SQL workbench goes to the database gateway's WebSocket listener (ADR-0073).
const dbGateway = process.env.BASTION_DB_GATEWAY_WEB_URL ?? 'http://localhost:8091';

export default defineConfig(({ mode }) => ({
  plugins: [react()],
  // The website's browser-only demo (src/demo, scripts/build-demo.sh):
  // served under /demo/, from its own entry.
  ...(mode === 'demo' ? { base: '/demo/' } : {}),
  server: {
    proxy: {
      '/api': { target: controlPlane, changeOrigin: false },
      '/terminal': { target: sshGateway, changeOrigin: false, ws: true },
      '/sql/ws': { target: dbGateway, changeOrigin: false, ws: true },
    },
  },
  build: {
    sourcemap: false,
    target: 'es2022',
    ...(mode === 'demo' ? { outDir: 'dist-demo', rolldownOptions: { input: 'demo.html' } } : {}),
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test-setup.ts'],
    restoreMocks: true,
    // The interface tests type whole forms with user-event, which is slow on
    // the CI runners when several jobs share the machine: 5 s was too short
    // there. In CI, a longer limit and fewer workers; locally, the defaults.
    ...(process.env.CI
      ? { testTimeout: 30_000, hookTimeout: 30_000, maxWorkers: 2 }
      : {}),
  },
}));
