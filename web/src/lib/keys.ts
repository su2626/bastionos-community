// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useLayoutEffect, useRef } from 'react';

function typing(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  return target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName);
}

/**
 * Binds single-key shortcuts while no field has the focus. A key "g x"
 * is a sequence: g, then x within a second. Modified keys are ignored so
 * browser shortcuts keep working.
 */
export function useKeys(bindings: Record<string, () => void>) {
  const ref = useRef(bindings);
  useLayoutEffect(() => {
    ref.current = bindings;
  });
  useEffect(() => {
    let prefix = '';
    let timer: ReturnType<typeof setTimeout> | undefined;
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey || typing(e.target)) return;
      const key = prefix ? `${prefix} ${e.key}` : e.key;
      clearTimeout(timer);
      prefix = '';
      const fn = ref.current[key];
      if (fn) {
        e.preventDefault();
        fn();
        return;
      }
      if (Object.keys(ref.current).some((k) => k.startsWith(`${e.key} `))) {
        prefix = e.key;
        timer = setTimeout(() => (prefix = ''), 1000);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      clearTimeout(timer);
    };
  }, []);
}
