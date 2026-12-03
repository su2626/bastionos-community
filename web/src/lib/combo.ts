// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

/** One choice of a search field. */
export interface ComboOption {
  id: string;
  label: string;
}

const fold = (s: string) => s.normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase();

/**
 * The options that contain the text (case and accents ignored), those that
 * start with it first, at most `limit`; `more` counts the rest, so the
 * field can ask for a longer text instead of showing hundreds of lines.
 */
export function matchOptions(options: readonly ComboOption[], text: string, limit = 30): { items: ComboOption[]; more: number } {
  const q = fold(text.trim());
  const hits = q === '' ? [...options] : options.filter((o) => fold(o.label).includes(q));
  if (q !== '') hits.sort((a, b) => Number(!fold(a.label).startsWith(q)) - Number(!fold(b.label).startsWith(q)));
  return { items: hits.slice(0, limit), more: Math.max(0, hits.length - limit) };
}
