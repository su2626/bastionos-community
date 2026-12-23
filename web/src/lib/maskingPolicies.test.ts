// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { maskPreview, splitColumns } from './maskingPolicies';

describe('maskPreview', () => {
  it('masks as the gateway does', () => {
    expect(maskPreview('partial', '4111111111111111', 0, 4)).toBe('************1111');
    expect(maskPreview('partial', '+41791234567', 2, 2)).toBe('+4********67');
    expect(maskPreview('partial', '123456', 8, 8)).toBe('12**56');
    expect(maskPreview('partial', '12', 0, 4)).toBe('******');
    expect(maskPreview('partial', 'ÉÉÉÉÉÉ', 0, 4)).toBe('****ÉÉ');
    expect(maskPreview('email', 'jeanne.dupont@example.com', 0, 0)).toBe('j***@example.com');
    expect(maskPreview('email', 'élise@exemple.ch', 0, 0)).toBe('é***@exemple.ch');
    expect(maskPreview('email', 'not an address', 0, 0)).toBe('******');
    expect(maskPreview('email', 'a@b@c', 0, 0)).toBe('******');
    expect(maskPreview('redact', 'anything', 0, 0)).toBe('******');
  });
  it('uses the text of the policy', () => {
    expect(maskPreview('redact', 'secret', 0, 0, '[masqué]')).toBe('[masqué]');
    expect(maskPreview('partial', '123456', 0, 2, '#')).toBe('####56');
    expect(maskPreview('email', 'jeanne@example.com', 0, 0, '•')).toBe('j•••@example.com');
    expect(maskPreview('email', 'nope', 0, 0, 'XX')).toBe('XX');
  });
  it('splits column patterns', () => {
    expect(splitColumns('card_number, *iban*\n\n phone* ')).toEqual(['card_number', '*iban*', 'phone*']);
  });
});
