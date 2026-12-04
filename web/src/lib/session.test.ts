// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { forgetActivity } from './session';

describe('sign-out', () => {
  afterEach(() => {
    localStorage.clear();
  });

  it('forgets the assets and accounts opened last, and keeps the choices', () => {
    const kept = ['bastionos.lang', 'bastionos.org', 'bastionos.nav.alice', 'bastionos.work.favorites.o1', 'bastionos.terminal.split.alice.o1', 'bastionos.terminal.favorites.o1', 'other.app'];
    const forgotten = ['bastionos.work.recent.o1', 'bastionos.work.recent.o2', 'bastionos.work.accounts.o1', 'bastionos.terminal.recent.o1'];
    for (const k of [...kept, ...forgotten]) localStorage.setItem(k, 'x');
    forgetActivity();
    for (const k of kept) expect(localStorage.getItem(k)).toBe('x');
    for (const k of forgotten) expect(localStorage.getItem(k)).toBeNull();
  });
});
