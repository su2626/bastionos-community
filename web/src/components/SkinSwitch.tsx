// SPDX-License-Identifier: BUSL-1.1
// Copyright (c) 2026 Lefeuvre IT Systems

import { useT } from '../lib/i18n';
import { useSession, useUpdatePreferences } from '../lib/session';
import { skinOf } from '../lib/themes';

/**
 * Switches between the two layouts from the top bar (ADR-0015): the
 * console (amber theme) and the classic one. The themes themselves stay in
 * Settings → Appearance.
 */
export function SkinSwitch({ className }: { className?: string }) {
  const t = useT();
  const { session } = useSession();
  const update = useUpdatePreferences();
  const classic = skinOf(session.preferences.ui_theme) === 'classic';
  return (
    <button
      type="button"
      className={className}
      title={t('skin.hint')}
      disabled={update.isPending}
      onClick={() => {
        update.mutate({ ui_theme: classic ? 'amber' : 'classic' });
      }}
    >
      {classic ? t('skin.toConsole') : t('skin.toClassic')}
    </button>
  );
}
