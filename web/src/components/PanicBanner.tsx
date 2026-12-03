// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Link } from 'react-router';
import { useT } from '../lib/i18n';
import { usePanicStatus, useQuorum } from '../lib/panic';
import { useSession } from '../lib/session';

/**
 * Panic mode in every frame (both skins): everyone sees that the
 * installation is frozen, which explains the refusals; a key holder who has
 * not generated their key yet is reminded to.
 */
export function PanicBanner() {
  const t = useT();
  const { session } = useSession();
  const status = usePanicStatus();
  const holder = status.data?.key_holder === true;
  const quorum = useQuorum(holder && status.data?.frozen === false);
  if (status.data?.frozen) {
    return (
      <p className="banner panic-banner" role="alert">
        <span>■ {t('panic.banner')}</span> <Link to="/panic">{t('panic.bannerAction')} →</Link>
      </p>
    );
  }
  const me = quorum.data?.holders.find((h) => h.user_id === session.user.id);
  if (me && !me.has_key) {
    return (
      <p className="banner warn" role="status">
        <span>{t('panic.holderBanner')}</span> <Link to="/panic?tab=quorum">{t('panic.holderBannerAction')} →</Link>
      </p>
    );
  }
  return null;
}
