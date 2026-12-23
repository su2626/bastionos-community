// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { pushCounts } from './inventory';
import { rulesBody, rulesDefault, rulesInput } from './passwordRules';

describe('password rules', () => {
  it('sends the length as a number and each symbol left out once', () => {
    expect(rulesBody({ length: '20', symbols: true, exclude: '#!#a' })).toEqual({ length: 20, symbols: true, exclude: '!#' });
    expect(rulesBody({ length: '', symbols: false, exclude: '!' })).toEqual({ length: 0, symbols: false, exclude: '' });
    expect(rulesDefault(rulesInput())).toBe(true);
    expect(rulesDefault({ length: '', symbols: false, exclude: '' })).toBe(false);
    expect(rulesInput({ length: 32, symbols: false, exclude: '' })).toEqual({ length: '32', symbols: false, exclude: '' });
  });

  it('counts the pushes of an application and why the others were not queued', () => {
    expect(
      pushCounts([
        { asset_id: 'a', account_id: '1', outcome: 'created', push: { status: 'queued' } },
        { asset_id: 'b', account_id: '2', outcome: 'created', push: { status: 'no_privileged_account' } },
        { asset_id: 'c', account_id: '3', outcome: 'created', push: { status: 'no_privileged_account' } },
        { asset_id: 'd', account_id: '4', outcome: 'already' },
      ]),
    ).toEqual({ queued: 1, failed: 2, reasons: ['no_privileged_account'] });
  });
});
