// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { components } from '../api-schema.gen';
import type { useT } from './i18n';

/*
 * How the passwords of the accounts made from a reusable account are
 * generated (ADR-0154): length, symbols or none, symbols left out.
 */

type Rules = components['schemas']['PasswordRules'];

/** The ten symbols a generated password may hold. */
export const PASSWORD_SYMBOLS = '!#%+-.:=@_';

/** The fields as typed: the length stays text until sent. */
export interface RulesInput {
  length: string;
  symbols: boolean;
  exclude: string;
}

export function rulesInput(r?: Rules): RulesInput {
  return { length: r?.length ? String(r.length) : '', symbols: r?.symbols !== false, exclude: r?.exclude ?? '' };
}

/** The rules to send: symbols outside the ten dropped, each kept once. */
export function rulesBody(r: RulesInput): Rules {
  const n = Number.parseInt(r.length, 10);
  let exclude = '';
  for (const c of PASSWORD_SYMBOLS) if (r.exclude.includes(c)) exclude += c;
  return { length: Number.isFinite(n) ? n : 0, symbols: r.symbols, exclude: r.symbols ? exclude : '' };
}

export function rulesSummary(t: ReturnType<typeof useT>, r: Rules): string {
  const symbols = !r.symbols
    ? t('acct.rulesNoSymbols')
    : r.exclude
      ? t('acct.rulesSymbolsBut', { exclude: r.exclude })
      : t('acct.rulesSymbols');
  return t('acct.rulesSummary', { length: r.length || 24, symbols });
}


/** Whether the rules typed are the default ones: nothing to send then. */
export function rulesDefault(r: RulesInput): boolean {
  const b = rulesBody(r);
  return !b.length && b.symbols && !b.exclude;
}
