// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { parseRotationMessage } from './rotation';

describe('parseRotationMessage', () => {
  it('reads what the gateway sends', () => {
    expect(parseRotationMessage('{"type":"ready","mode":"rotate"}')).toEqual({ kind: 'ready' });
    expect(parseRotationMessage('{"type":"rotation","outcome":"succeeded"}')).toEqual({ kind: 'outcome', outcome: 'succeeded', reason: '' });
    expect(parseRotationMessage('{"type":"rotation","outcome":"uncertain","reason":"verify_unreachable"}')).toEqual({
      kind: 'outcome', outcome: 'uncertain', reason: 'verify_unreachable',
    });
    expect(parseRotationMessage('{"type":"error","code":"ACCESS_DENIED","message":"no"}')).toEqual({ kind: 'error', code: 'ACCESS_DENIED', message: 'no' });
  });
  it('ignores anything else', () => {
    expect(parseRotationMessage('{"type":"rotation","outcome":"maybe"}')).toBeNull();
    expect(parseRotationMessage('{"type":"exit"}')).toBeNull();
    expect(parseRotationMessage('not json')).toBeNull();
  });
});
