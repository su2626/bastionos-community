// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useState } from 'react';
import { useLang } from '../lib/i18n';

/** The current time, refreshed every second. */
export function Clock() {
  const lang = useLang();
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const id = setInterval(() => {
      setNow(new Date());
    }, 1000);
    return () => {
      clearInterval(id);
    };
  }, []);
  const tag = lang === 'fr' ? 'fr-FR' : 'en-GB';
  return (
    <time dateTime={now.toISOString()}>
      {now.toLocaleDateString(tag, { day: '2-digit', month: '2-digit' })} {now.toLocaleTimeString(tag)}
    </time>
  );
}
