// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { ReactNode } from 'react';
import { Link, NavLink, Navigate, Outlet, useLocation, useNavigate } from 'react-router';
import { useT } from '../lib/i18n';
import { useGoKeys } from '../lib/gokeys';
import { SETTINGS, useNav, type NavItem } from '../lib/nav';
import { useIsAdmin, useLogout, useReadsInventory, useSession } from '../lib/session';
import { skinOf } from '../lib/themes';
import { BrandBanner, BrandMark } from './Brand';
import { ClassicLayout } from './Classic';
import { Clock } from './Clock';
import { Palette, PaletteButton } from './Palette';
import { LicenseBanner } from './LicenseBanner';
import { PanicBanner } from './PanicBanner';
import { SkinSwitch } from './SkinSwitch';
import { UpdateChip } from './UpdateNotice';

/** The amber status line at the top of every signed-in screen. */
export function StatusBar() {
  const t = useT();
  const { session, orgs, org, setOrg } = useSession();
  const logout = useLogout();
  const navigate = useNavigate();
  return (
    <header className="status">
      <span className="brand">
        <BrandMark theme={session.preferences.ui_theme} upper />
      </span>
      {orgs.length > 1 ? (
        <label>
          <span className="sr-only">{t('status.org')}</span>
          <select
            value={org?.id ?? ''}
            onChange={(e) => {
              setOrg(e.target.value);
            }}
          >
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.slug}
              </option>
            ))}
          </select>
        </label>
      ) : (
        <span>{org?.slug ?? t('status.noOrg')}</span>
      )}
      <span>{session.user.username}</span>
      <span className="r">
        <PaletteButton />
      </span>
      <UpdateChip />
      <Clock />
      <SkinSwitch />
      <button
        type="button"
        onClick={() => {
          logout.mutate(undefined, {
            onSettled: () => {
              void navigate('/login');
            },
          });
        }}
      >
        {t('nav.logout')}
      </button>
    </header>
  );
}

/** A link of the menu, in a new browser tab for the terminal space. */
function RailLink({ item, collapsed }: { item: NavItem; collapsed: boolean }) {
  const t = useT();
  const label = t(item.label);
  return (
    <NavLink
      to={item.to}
      end={item.end ?? false}
      {...(collapsed ? { 'aria-label': label, title: label } : {})}
      {...(item.newTab ? { target: '_blank', rel: 'noopener', title: `${label} · ${t('terminal.newTab')}` } : {})}
    >
      <b>{item.code}</b>
      {!collapsed && <span className="lb">{label}</span>}
      {item.count && (
        <span className="nc num" aria-label={t('nav.waiting', { n: item.count })}>
          {item.count}
        </span>
      )}
      {!collapsed && item.newTab && (
        <span className="nt" aria-hidden="true">
          ↗
        </span>
      )}
    </NavLink>
  );
}

/**
 * The left rail of the console: the space selector on top (three-letter
 * codes, the open one in reverse video), the sections of that space, the
 * settings and the fold switch at the foot. Folded, only the codes remain.
 */
export function Rail() {
  const t = useT();
  const { spaces, space, collapsed, toggle, open, shut, fold } = useNav();
  return (
    <nav className={`rail${collapsed ? ' folded' : ''}`} aria-label={t('rail.label')}>
      {spaces.length > 1 && (
        <div className="spaces" role="group" aria-label={t('nav.spaces')}>
          {spaces.map((s, i) => (
            <button
              key={s.id}
              type="button"
              aria-pressed={s.id === space.id}
              title={`${t(s.title)} · g ${String(i + 1)}`}
              onClick={() => {
                open(s.id);
              }}
            >
              {s.code}
            </button>
          ))}
        </div>
      )}
      {!collapsed && (
        <div className="space-name">
          <b>{t(space.title)}</b>
        </div>
      )}
      {space.sections.map((sec, i) => {
        const hidden = !collapsed && shut(sec);
        return (
          <div key={sec.title ?? i} className={`sect${hidden ? ' shut' : ''}`}>
            {sec.title && !collapsed ? (
              <button type="button" className="st" aria-expanded={!hidden} onClick={() => { fold(sec); }}>
                {t(sec.title)}
                {hidden && <span className="n">{sec.items.length}</span>}
              </button>
            ) : (
              i > 0 && <div className="gap" />
            )}
            {sec.items.map((item) => (
              <RailLink key={item.to} item={item} collapsed={collapsed} />
            ))}
          </div>
        );
      })}
      <div className="foot">
        <RailLink item={SETTINGS} collapsed={collapsed} />
        <button
          type="button"
          className="fold"
          aria-expanded={!collapsed}
          title={`${t(collapsed ? 'nav.expand' : 'nav.collapse')} · g m`}
          onClick={toggle}
        >
          <b aria-hidden="true">{collapsed ? '»' : '«'}</b>
          {collapsed ? <span className="sr-only">{t('nav.expand')}</span> : <span className="lb">{t('nav.collapse')}</span>}
        </button>
      </div>
    </nav>
  );
}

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

/** Layout of the signed-in screens: status bar, rail, page; or the classic layout. */
/**
 * The terminal space is a page of its own, opened in a tab of its own: the
 * whole window for the terminals, without the menu nor the page title.
 */
function useFullPage(): boolean {
  return useLocation().pathname === '/terminal';
}

export function ConsoleLayout() {
  useGoKeys();
  const { session } = useSession();
  const full = useFullPage();
  if (skinOf(session.preferences.ui_theme) === 'classic') return <ClassicLayout />;
  return (
    <div className={`app${full ? ' app-full' : ''}`}>
      <BrandBanner />
      <StatusBar />
      <MFABanner />
      <PanicBanner />
      <LicenseBanner />
      <div className="body">
        {!full && <Rail />}
        <main className="main">
          <Outlet />
        </main>
      </div>
      <Palette />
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
