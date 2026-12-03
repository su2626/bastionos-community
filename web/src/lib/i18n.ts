// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { createContext, useContext } from 'react';
import { en, fr, type Key } from './messages';

export type Lang = 'fr' | 'en';

const dicts: Record<Lang, Record<Key, string>> = { fr, en };

/** Resolves a locale preference ("auto" follows the browser). */
export function resolveLang(pref: string | undefined): Lang {
  if (pref === 'fr' || pref === 'en') return pref;
  const nav = typeof navigator !== 'undefined' ? navigator.language : 'fr';
  return nav.toLowerCase().startsWith('en') ? 'en' : 'fr';
}

/** The interface language; render <LangContext value={lang}> to set it. */
export const LangContext = createContext<Lang>('fr');

export type T = (key: Key, vars?: Record<string, string | number>) => string;

/** Returns the translation function of the current language. */
export function useT(): T {
  const lang = useContext(LangContext);
  return (key, vars) => {
    let s = dicts[lang][key];
    if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, String(v));
    return s;
  };
}

export function useLang(): Lang {
  return useContext(LangContext);
}

/** Formats a date and time in the current language. */
export function useDateFormat() {
  const lang = useLang();
  const tag = lang === 'fr' ? 'fr-FR' : 'en-GB';
  return {
    dateTime: (iso: string) =>
      new Date(iso).toLocaleString(tag, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }),
    /** To the second, with the year: for histories read line by line. */
    stamp: (iso: string) =>
      new Date(iso).toLocaleString(tag, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }),
    date: (iso: string) => new Date(iso).toLocaleDateString(tag, { day: '2-digit', month: '2-digit', year: 'numeric' }),
    time: (iso: string) => new Date(iso).toLocaleTimeString(tag, { hour: '2-digit', minute: '2-digit' }),
    longDate: (d: Date) => d.toLocaleDateString(tag, { weekday: 'long', day: 'numeric', month: 'long' }),
    number: (n: number) => n.toLocaleString(tag),
  };
}
