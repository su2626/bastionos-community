// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import '@testing-library/jest-dom/vitest';
import { configure } from '@testing-library/react';
import { resetNavMemory } from './lib/nav';

// waitFor and findBy give up after one second by default, which a busy CI
// runner does not always leave them (Connect.test.tsx, 2026-11-29): a test
// that passes is as fast as before, only a slow one waits longer.
configure({ asyncUtilTimeout: 4000 });

// The menu caches what it remembers; tests clear the storage between cases.
afterEach(() => {
  resetNavMemory();
});
