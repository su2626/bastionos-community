// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { TermState } from '../components/WebTerminal';
import type { useT } from './i18n';
import { refusalKey } from './terminal';

/** The line above a terminal: what it is doing, and its tone. */
export function stateLine(t: ReturnType<typeof useT>, s: TermState): { text: string; tone: string } {
  switch (s.kind) {
    case 'connecting':
      return { text: t('term.connecting'), tone: 'd' };
    case 'open':
      return { text: t('term.open', { target: s.target }), tone: 'go' };
    case 'ended':
      return {
        text:
          s.reason === 'terminated'
            ? t('term.terminated')
            : s.reason === 'control_plane_lost'
              ? t('term.lost')
              : s.reason === 'expired'
                ? t('term.expired')
                : s.status !== undefined
                  ? t('term.exited', { status: s.status })
                  : t('term.closed'),
        tone: 'd',
      };
    case 'refused':
      return { text: t(refusalKey(s.code)), tone: 'bad' };
  }
}

