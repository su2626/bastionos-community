// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Link } from 'react-router';
import { useDateFormat, useT } from '../lib/i18n';
import { licenseNotice, useLicense } from '../lib/license';
import { useSession } from '../lib/session';

/**
 * The end of the license, for those who manage it (ADR-0098): 30 days
 * ahead, during the grace period, and once the Enterprise functions have
 * stopped. Sessions, audit and data are never touched; the banner says so.
 */
export function LicenseBanner() {
  const t = useT();
  const fmt = useDateFormat();
  const { permissions } = useSession();
  const can = permissions.has('installation:license:read');
  const st = useLicense(can);
  const notice = can ? licenseNotice(st.data, new Date()) : undefined;
  if (!notice) return null;
  const text =
    notice.kind === 'ended'
      ? t('license.banner.ended')
      : t(notice.kind === 'grace' ? 'license.banner.grace' : 'license.banner.ending', { date: fmt.date(notice.until) });
  return (
    <p className={notice.kind === 'ending' ? 'banner warn' : 'banner'} role={notice.kind === 'ending' ? 'status' : 'alert'}>
      <span>{text}</span> <Link to="/admin/license">{t('license.banner.action')} →</Link>
    </p>
  );
}
