// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Link } from 'react-router';
import { useDateFormat, useT } from '../lib/i18n';
import { licenseNotice, useLicense, type LicenseNotice } from '../lib/license';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';

const TEXT: Record<LicenseNotice['kind'], Key> = {
  ending: 'license.banner.ending',
  grace: 'license.banner.grace',
  ended: 'license.banner.ended',
  revoked: 'license.banner.revoked',
  noContact: 'license.banner.noContact',
  contactClosed: 'license.banner.contactClosed',
  replaced: 'license.banner.replaced',
  replacedClosed: 'license.banner.replacedClosed',
};

/**
 * The end of the license, for those who manage it (ADR-0098): 30 days
 * ahead, during the grace period, and once the Enterprise functions have
 * stopped; its revocation, and a daily contact that fails (ADR-0162). Sessions, audit and data are never touched; the banner says so.
 */
export function LicenseBanner() {
  const t = useT();
  const fmt = useDateFormat();
  const { permissions } = useSession();
  const can = permissions.has('installation:license:read');
  const st = useLicense(can);
  const notice = can ? licenseNotice(st.data, new Date()) : undefined;
  if (!notice) return null;
  const text = t(TEXT[notice.kind], 'until' in notice ? { date: fmt.date(notice.until) } : undefined);
  const early = notice.kind === 'ending' || notice.kind === 'noContact' || notice.kind === 'replaced';
  return (
    <p className={early ? 'banner warn' : 'banner'} role={early ? 'status' : 'alert'}>
      <span>{text}</span> <Link to="/admin/license">{t('license.banner.action')} →</Link>
    </p>
  );
}
