// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { matchOptions } from './combo';

const opts = Array.from({ length: 400 }, (_, i) => ({ id: `a${String(i)}`, label: `srv-${String(i).padStart(3, '0')}` }));

describe('search field', () => {
  it('shows at most the limit and counts the rest', () => {
    const r = matchOptions(opts, '');
    expect(r.items).toHaveLength(30);
    expect(r.more).toBe(370);
  });

  it('matches anywhere, case and accents ignored, prefixes first', () => {
    const r = matchOptions([{ id: '1', label: 'Équipe réseau' }, { id: '2', label: 'reseau-lab' }], 'RESEAU');
    expect(r.items.map((o) => o.id)).toEqual(['2', '1']);
    expect(matchOptions(opts, '-39').items.map((o) => o.label)).toEqual(['srv-390', 'srv-391', 'srv-392', 'srv-393', 'srv-394', 'srv-395', 'srv-396', 'srv-397', 'srv-398', 'srv-399']);
  });
});
