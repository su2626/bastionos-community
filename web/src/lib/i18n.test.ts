// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { en, fr, type Key } from './messages';
import { de } from './messages.de';
import { es } from './messages.es';
import { it as itDict } from './messages.it';
import { pt } from './messages.pt';
import { dateTag, LANGS, resolveLang, sizeText } from './i18n';

const placeholders = (s: string) => (s.match(/\{[a-zA-Z0-9_]+\}/g) ?? []).sort().join(',');

describe('translations', () => {
  const dicts: Record<string, Record<Key, string>> = { en, de, es, it: itDict, pt };
  for (const [lang, dict] of Object.entries(dicts)) {
    it(`${lang} keeps the placeholders of the French reference`, () => {
      const wrong = (Object.keys(fr) as Key[]).filter((k) => placeholders(dict[k]) !== placeholders(fr[k]));
      expect(wrong).toEqual([]);
    });
  }
});

describe('resolveLang', () => {
  it('keeps a supported preference', () => {
    for (const l of LANGS) expect(resolveLang(l)).toBe(l);
  });
  it('maps every language to a date tag', () => {
    expect(LANGS.map(dateTag)).toEqual(['fr-FR', 'en-GB', 'de-DE', 'it-IT', 'es-ES', 'pt-PT']);
  });
});

describe('sizeText', () => {
  it('writes the unit of the language', () => {
    expect(sizeText(512, 'fr')).toBe('512 o');
    expect(sizeText(2048, 'fr')).toBe('2.0 Kio');
    expect(sizeText(512, 'en')).toBe('512 B');
    expect(sizeText(2048, 'de')).toBe('2.0 KiB');
    expect(sizeText(5 * 1024 * 1024 * 1024, 'en')).toBe('5.0 GiB');
  });
});
