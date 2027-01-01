// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { ReactNode } from 'react';
import { Link, Navigate, Outlet, useLocation } from 'react-router';
import { useT } from '../lib/i18n';
import { useGoKeys } from '../lib/gokeys';
import { useNav } from '../lib/nav';
import { useIsAdmin, useReadsInventory, useSession } from '../lib/session';
import { BrandBanner } from './Brand';
import { LicenseBanner } from './LicenseBanner';
import { Palette } from './Palette';
import { PanicBanner } from './PanicBanner';
import { Shortcuts } from './Shortcuts';
import { PageTabs, SideMenu } from './SideMenu';
import { TopBar } from './TopBar';

/**
 * Warning for an administrator without a second factor: shown while the
 * installation does not make administrators enrol (ADR-0022).
 */
export function MFABanner() {
  const t = useT();
  const { session } = useSession();
  if (!session.admin_without_mfa) return null;
  return (
    <p className="banner" role="alert">
      <span>{t('mfa.banner')}</span>{' '}
      <Link to="/settings?s=security">{t('mfa.bannerAction')} →</Link>
    </p>
  );
}

/**
 * The terminal space is a page of its own, opened in a tab of its own: the
 * whole window for the terminals, under a bar that it draws itself.
 */
function useFullPage(): boolean {
  return useLocation().pathname === '/terminal';
}

/** Layout of the signed-in screens: top bar, menu, page. */
export function ConsoleLayout() {
  useGoKeys();
  const nav = useNav();
  const full = useFullPage();
  return (
    <div className={`app${full ? ' app-full' : ''}`}>
      <BrandBanner />
      {!full && <TopBar nav={nav} />}
      <MFABanner />
      <PanicBanner />
      <LicenseBanner />
      <div className="body">
        {!full && <SideMenu nav={nav} />}
        <main className="main">
          {!full && <PageTabs nav={nav} />}
          <Outlet />
        </main>
      </div>
      <Palette />
      <Shortcuts terminal={full} />
    </div>
  );
}

/**
 * The console's first page: the dashboard for those who read the inventory,
 * otherwise the first page their rights open.
 */
export function AdminIndex({ dashboard }: { dashboard: ReactNode }) {
  const inventory = useReadsInventory();
  const { spaces } = useNav();
  if (inventory) return dashboard;
  const first = spaces.find((s) => s.id === 'console')?.sections[0]?.items[0] ?? spaces.find((s) => s.id === 'audit')?.sections[0]?.items[0];
  return <Navigate to={first?.to ?? '/'} replace />;
}

/** Admin pages: users without an administrative right go to their portal. */
export function RequireAdmin() {
  const admin = useIsAdmin();
  const { permissionsLoading } = useSession();
  const t = useT();
  if (permissionsLoading) return <p className="pad d">{t('common.loading')}</p>;
  if (!admin) return <Navigate to="/" replace />;
  return <Outlet />;
}

export function NotFound() {
  const t = useT();
  const loc = useLocation();
  return (
    <div className="pad">
      <div className="head">
        <h1>404</h1>
        <span className="d">{loc.pathname}</span>
      </div>
      <p className="d pad">{t('common.notFound')}</p>
    </div>
  );
}
