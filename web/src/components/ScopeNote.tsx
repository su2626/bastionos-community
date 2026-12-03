// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import { useMyScope } from '../lib/supervision';

/**
 * Says, on the pages that list other people's sessions, that the list is
 * narrowed to the people the caller oversees (ADR-0069). Nothing for who
 * sees the whole organization.
 */
export function ScopeNote() {
  const t = useT();
  const { org, permissions } = useSession();
  const scoped = permissions.has('sessions:read') && !permissions.has('installation:organizations:read');
  const scope = useMyScope(org?.id ?? '', scoped);
  if (!scoped || !scope.data || scope.data.all) return null;
  const others = scope.data.total - 1;
  return (
    <p className="callout" role="note">
      {others > 0 ? t('sup.note', { n: others }) : t('sup.noteNone')}
    </p>
  );
}
