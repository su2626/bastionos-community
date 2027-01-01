// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { createContext, useContext, useEffect, useState } from 'react';
import { en, fr, type Key } from './messages';

/** The interface languages, those of the website and the desktop client. */
export const LANGS = ['fr', 'en', 'de', 'it', 'es', 'pt'] as const;
export type Lang = (typeof LANGS)[number];

type Dict = Record<Key, string>;

// French and English ship with the page; the others load on first use.
const dicts: Partial<Record<Lang, Dict>> = { fr, en };
const loaders: Partial<Record<Lang, () => Promise<Dict>>> = {
  de: () => import('./messages.de').then((m) => m.de),
  it: () => import('./messages.it').then((m) => m.it),
  es: () => import('./messages.es').then((m) => m.es),
  pt: () => import('./messages.pt').then((m) => m.pt),
};

function isLang(v: string): v is Lang {
  return (LANGS as readonly string[]).includes(v);
}

/** Resolves a locale preference ("auto" follows the browser). */
export function resolveLang(pref: string | undefined): Lang {
  if (pref && isLang(pref)) return pref;
  const nav = typeof navigator !== 'undefined' ? navigator.language : 'fr';
  const base = nav.toLowerCase().slice(0, 2);
  return isLang(base) ? base : 'fr';
}

/** Loads the strings of lang; resolves at once when they are there. */
export async function loadLang(lang: Lang): Promise<void> {
  if (dicts[lang]) return;
  const load = loaders[lang];
  if (load) dicts[lang] = await load();
}

/** Returns lang once its strings are loaded, English until then. */
export function useLoadedLang(lang: Lang): Lang {
  const [, setReady] = useState(0);
  const ready = Boolean(dicts[lang]);
  useEffect(() => {
    if (ready) return;
    let live = true;
    void loadLang(lang).then(() => {
      if (live) setReady((n) => n + 1);
    });
    return () => {
      live = false;
    };
  }, [lang, ready]);
  return ready ? lang : 'en';
}

const DATE_TAGS: Record<Lang, string> = { fr: 'fr-FR', en: 'en-GB', de: 'de-DE', it: 'it-IT', es: 'es-ES', pt: 'pt-PT' };

/** The BCP 47 tag used to format dates and numbers in lang. */
export function dateTag(lang: Lang): string {
  return DATE_TAGS[lang];
}

/** The interface language; render <LangContext value={lang}> to set it. */
export const LangContext = createContext<Lang>('fr');

export type T = (key: Key, vars?: Record<string, string | number>) => string;

/** Returns the translation function of the current language. */
export function useT(): T {
  const lang = useContext(LangContext);
  return (key, vars) => {
    let s = (dicts[lang] ?? en)[key];
    if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, String(v));
    return s;
  };
}

export function useLang(): Lang {
  return useContext(LangContext);
}

/** Formats a date and time in the current language. */
/** A size for people: "512 o", "2.0 Kio" in French, "512 B", "2.0 KiB" elsewhere. */
export function sizeText(n: number, lang: Lang): string {
  const unit = lang === 'fr' ? 'o' : 'B';
  if (n < 1024) return `${String(n)} ${unit}`;
  const units = ['Ki', 'Mi', 'Gi', 'Ti'];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[u] ?? ''}${unit}`;
}

export function useDateFormat() {
  const lang = useLang();
  const tag = dateTag(lang);
  return {
    dateTime: (iso: string) =>
      new Date(iso).toLocaleString(tag, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }),
    /** To the second, with the year: for histories read line by line. */
    stamp: (iso: string) =>
      new Date(iso).toLocaleString(tag, { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }),
    date: (iso: string) => new Date(iso).toLocaleDateString(tag, { day: '2-digit', month: '2-digit', year: 'numeric' }),
    time: (iso: string) => new Date(iso).toLocaleTimeString(tag, { hour: '2-digit', minute: '2-digit' }),
    longDate: (d: Date) => d.toLocaleDateString(tag, { weekday: 'long', day: 'numeric', month: 'long' }),
    size: (n: number) => sizeText(n, lang),
    number: (n: number) => n.toLocaleString(tag),
  };
}
