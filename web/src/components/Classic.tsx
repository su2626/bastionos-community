// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router';
import { useT } from '../lib/i18n';
import { itemOfPath, SETTINGS, useNav, type IconName, type NavItem, type NavSpace, type SpaceId } from '../lib/nav';
import { useLogout, useSession } from '../lib/session';
import { BrandBanner, BrandMark } from './Brand';
import { Clock } from './Clock';
import { Palette, PaletteButton } from './Palette';
import { LicenseBanner } from './LicenseBanner';
import { PanicBanner } from './PanicBanner';
import { SkinSwitch } from './SkinSwitch';
import { UpdateChip } from './UpdateNotice';

/*
 * The classic layout of the console (ADR-0015): a top bar, a side menu
 * grouped by subject, a breadcrumb above each page. The pages are the same
 * as in the console layout; only the frame and the styles (skin-classic.css)
 * change.
 */

/** A stroke icon of the side menu, 16 px, drawn for BastionOS. */
function Icon({ d }: { d: string }) {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

const ICONS: Record<IconName | 'fold' | 'unfold' | 'chev', string> = {
  dash: 'M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z',
  home: 'M3 4h18v16H3zM7 9l3 3-3 3M13 15h4',
  term: 'M4 17l6-5-6-5M12 19h8',
  adhoc: 'M4 5h16v14H4zM7 9l3 3-3 3M13 15h4M15 2v3M9 2v3',
  shares: 'M6 12a3 3 0 1 0 0 .01M18 6a3 3 0 1 0 0 .01M18 18a3 3 0 1 0 0 .01M8.6 10.7l6.8-3.4M8.6 13.3l6.8 3.4',
  databases: 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
  desktops: 'M3 4h18v12H3zM8 20h8M12 16v4',
  assets: 'M3 4h18v7H3zM3 13h18v7H3zM7 7.5h.01M7 16.5h.01',
  rules: 'M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z',
  sessions: 'M3 12h4l3-8 4 16 3-8h4',
  audit: 'M14 3H6v18h12V7zM14 3v4h4M9 12h6M9 16h6',
  settings: 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2',
  license: 'M4 3h16v18H4zM8 8h8M8 12h8M8 16h4',
  branding: 'M4 4h16v6H4zM4 14h7v6H4zM15 14h5v6h-5zM8 7h.01',
  accounts: 'M7 10V7a5 5 0 0 1 10 0v3M5 10h14v11H5zM12 14v3',
  zones: 'M3 5h18v14H3zM3 12h7M14 12h7M10 9l3 3-3 3',
  connectors: 'M4 15h6v5H4zM14 4h6v5h-6zM7 15v-3h10V9',
  relays: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
  users: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-4 4-6 8-6s8 2 8 6',
  roles: 'M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6zM9 12l2 2 4-4',
  supervision: 'M12 3a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM12 8v8M5 16v-3h14v3M5 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM12 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4zM19 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4z',
  directories: 'M4 4h16v4H4zM4 10h16v4H4zM4 16h16v4H4zM7 6h.01M7 12h.01M7 18h.01',
  providers: 'M15 7a3 3 0 1 1 0 6 3 3 0 0 1 0-6zM12.5 11.5L4 20M7 17l2 2M5 19l2 2',
  commands: 'M4 4h16v16H4zM8 9l3 3-3 3M13 15h3',
  masking: 'M3 5h18v14H3zM3 10h18M8 10v9M7 14.5h-1M11 14.5h6M11 17h4',
  history: 'M4 6l3 3-3 3M11 12h9M4 18h16',
  orgs: 'M3 21V8l6-4 6 4v13M15 21V11h6v10M7 10h4M7 14h4M7 18h4',
  work: 'M4 8h16v11H4zM9 8V5h6v3M4 13h16',
  console: 'M3 4h18v12H3zM8 20h8M12 16v4',
  inspect: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-5-5',
  panic: 'M12 3l10 18H2zM12 10v5M12 18h.01',
  requests: 'M5 3h10l4 4v14H5zM9 12l2 2 4-4M9 17h6',
  workflows: 'M5 5a2 2 0 1 0 0 .01M19 12a2 2 0 1 0 0 .01M5 19a2 2 0 1 0 0 .01M7 5h4l4 7M7 19h4l4-7',
  reviews: 'M4 5h16v10H4zM7 9l2 2-2 2M11 13h4M9 19h6M12 15v4',
  rotations: 'M20 12a8 8 0 0 1-14.3 4.9M4 12a8 8 0 0 1 14.3-4.9M18 3v4h-4M6 21v-4h4',
  discovery: 'M10 4a6 6 0 1 0 0 12 6 6 0 0 0 0-12zM20 20l-5.5-5.5M7 10h6M10 7v6',
  recert: 'M9 4h6v3H9zM6 6H5v15h14V6h-1M9 13l2 2 4-4',
  compliance: 'M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6zM8.5 12l2.5 2.5 4.5-4.5',
  operations: 'M3 12h4l2-5 4 10 2-5h6',
  alerts: 'M7 2h10v20H7zM11 18h2M12 7v5M12 14.5h.01',
  security: 'M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6zM12 8v5M12 16h.01',
  fold: 'M4 4v16M15 7l-5 5 5 5',
  unfold: 'M4 4v16M10 7l5 5-5 5',
  chev: 'M7 10l5 5 5-5',
  groups: 'M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM2 20c0-3.5 3-5.5 7-5.5s7 2 7 5.5M16 4.5a3.5 3.5 0 0 1 0 6.5M18 14.8c2.4.6 4 2.4 4 5.2',
};

/** The menu of the open space, folded to its icons on request. */
function SideMenu() {
  const t = useT();
  const { spaces, space, collapsed, toggle, open, shut, fold } = useNav();
  return (
    <nav className={`cside${collapsed ? ' folded' : ''}`} aria-label={t('rail.label')}>
      <SpaceSwitch spaces={spaces} space={space} collapsed={collapsed} onOpen={open} />
      <div className="cmenu">
        {space.sections.map((g, i) => {
          const hidden = !collapsed && shut(g);
          return (
            <div key={g.title ?? i} className={hidden ? 'shut' : undefined}>
              {g.title && !collapsed ? (
                <button type="button" className="grp" aria-expanded={!hidden} onClick={() => { fold(g); }}>
                  {t(g.title)}
                  <Icon d={ICONS.chev} />
                </button>
              ) : (
                i > 0 && <div className="cgap" />
              )}
              {g.items.map((i) => (
                <MenuLink key={i.to} item={i} collapsed={collapsed} />
              ))}
            </div>
          );
        })}
      </div>
      <div className="cfoot">
        <MenuLink item={SETTINGS} collapsed={collapsed} />
        <button type="button" className="cfold" aria-expanded={!collapsed} title={`${t(collapsed ? 'nav.expand' : 'nav.collapse')} · g m`} onClick={toggle}>
          <Icon d={ICONS[collapsed ? 'unfold' : 'fold']} />
          {collapsed ? <span className="sr-only">{t('nav.expand')}</span> : t('nav.collapse')}
        </button>
      </div>
    </nav>
  );
}

function MenuLink({ item, collapsed }: { item: NavItem; collapsed: boolean }) {
  const t = useT();
  const label = t(item.title);
  return (
    <NavLink
      to={item.to}
      end={item.end ?? false}
      {...(collapsed ? { 'aria-label': label, title: label } : {})}
      {...(item.newTab ? { target: '_blank', rel: 'noopener', title: `${label} · ${t('terminal.newTab')}` } : {})}
    >
      <Icon d={ICONS[item.icon]} />
      {!collapsed && label}
      {item.count && (
        <span className="nc num" aria-label={t('nav.waiting', { n: item.count })}>
          {item.count}
        </span>
      )}
    </NavLink>
  );
}

/** The space selector, on top of the menu: the open space, the others in a list. */
function SpaceSwitch({ spaces, space, collapsed, onOpen }: { spaces: NavSpace[]; space: NavSpace; collapsed: boolean; onOpen: (id: SpaceId) => void }) {
  const t = useT();
  const [shown, setShown] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const listId = useId();
  useEffect(() => {
    if (!shown) return;
    const away = (e: MouseEvent) => {
      if (box.current && !box.current.contains(e.target as Node)) setShown(false);
    };
    document.addEventListener('mousedown', away);
    return () => {
      document.removeEventListener('mousedown', away);
    };
  }, [shown]);
  if (spaces.length < 2)
    return collapsed ? null : (
      <div className="cspace one">
        <Icon d={ICONS[space.icon]} />
        <span>{t(space.title)}</span>
      </div>
    );
  return (
    <div
      className="cspace-box"
      ref={box}
      onKeyDown={(e) => {
        if (e.key === 'Escape' && shown) {
          e.stopPropagation();
          setShown(false);
          box.current?.querySelector('button')?.focus();
        }
      }}
    >
      <button
        type="button"
        className="cspace"
        aria-haspopup="true"
        aria-expanded={shown}
        aria-controls={listId}
        title={collapsed ? `${t('nav.switch')} · ${t(space.title)}` : t('nav.switch')}
        onClick={() => {
          setShown(!shown);
        }}
      >
        <Icon d={ICONS[space.icon]} />
        {collapsed ? <span className="sr-only">{t(space.title)}</span> : <span>{t(space.title)}</span>}
        {!collapsed && <Icon d={ICONS.chev} />}
      </button>
      {shown && (
        <ul className="cspaces" id={listId} aria-label={t('nav.spaces')}>
          {spaces.map((s, i) => (
            <li key={s.id}>
              <button
                type="button"
                aria-current={s.id === space.id ? 'true' : undefined}
                onClick={() => {
                  setShown(false);
                  onOpen(s.id);
                }}
              >
                <Icon d={ICONS[s.icon]} />
                <span className="n">
                  <b>{t(s.title)}</b>
                  <span>{t(s.hint)}</span>
                </span>
                <kbd>g {i + 1}</kbd>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function TopBar() {
  const t = useT();
  const { session, orgs, org, setOrg } = useSession();
  const logout = useLogout();
  const navigate = useNavigate();
  const name = session.user.display_name || session.user.username;
  return (
    <header className="ctop">
      <Link className="clogo" to="/">
        <BrandMark
          theme={session.preferences.ui_theme}
          fallback={
            <>
              <i aria-hidden="true">B</i>BastionOS
            </>
          }
        />
      </Link>
      {orgs.length > 1 ? (
        <label className="corg" data-label={t('cls.org')}>
          <span className="sr-only">{t('status.org')}</span>
          <select
            value={org?.id ?? ''}
            onChange={(e) => {
              setOrg(e.target.value);
            }}
          >
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.display_name || o.slug}
              </option>
            ))}
          </select>
        </label>
      ) : (
        <span className="corg" data-label={t('cls.org')}>{org ? org.display_name || org.slug : t('status.noOrg')}</span>
      )}
      <div className="r">
        <UpdateChip className="cupd" />
        <PaletteButton className="cpal" />
        <Link to="/terminal" target="_blank" rel="noopener" title={t('terminal.newTab')}>
          {t('cls.terminal')}
        </Link>
        <SkinSwitch className="cskin" />
        <Clock />
        <span className="cname">{name}</span>
        <button
          type="button"
          className="cout"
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
      </div>
    </header>
  );
}

/** Where the page sits: the space, its section, the page, and a detail page under it. */
function useCrumbs(): { label: string; to?: string }[] {
  const t = useT();
  const { pathname } = useLocation();
  const { spaces } = useNav();
  if (pathname === '/settings') return [{ label: t('cls.crumbHome'), to: '/' }, { label: t('cls.settings') }];
  const at = itemOfPath(spaces, pathname);
  if (!at) return [{ label: t('cls.crumbHome'), to: '/' }];
  const first = at.space.sections.flatMap((s) => s.items).find((i) => !i.newTab);
  const crumbs: { label: string; to?: string }[] = [{ label: t(at.space.title), ...(first && first.to !== pathname ? { to: first.to } : {}) }];
  if (at.section.title) crumbs.push({ label: t(at.section.title) });
  crumbs.push({ label: t(at.item.title), ...(at.exact ? {} : { to: at.item.to }) });
  if (!at.exact && !pathname.startsWith('/connect')) crumbs.push({ label: t(at.item.to === '/admin/assets' ? 'cls.asset' : 'cls.session') });
  return crumbs;
}

function Crumbs() {
  const t = useT();
  const crumbs = useCrumbs();
  const items: ReactNode[] = [];
  crumbs.forEach((c, i) => {
    if (i > 0)
      items.push(
        <span key={`s${String(i)}`} aria-hidden="true">
          /
        </span>,
      );
    const last = i === crumbs.length - 1;
    items.push(
      c.to && !last ? (
        <Link key={c.label} to={c.to}>
          {c.label}
        </Link>
      ) : (
        <span key={c.label} aria-current={last ? 'page' : undefined}>
          {c.label}
        </span>
      ),
    );
  });
  return (
    <nav className="ccrumb" aria-label={t('cls.crumbs')}>
      {items}
    </nav>
  );
}

export function ClassicLayout() {
  const t = useT();
  const { session } = useSession();
  const full = useLocation().pathname === '/terminal';
  return (
    <div className={`app classic${full ? ' app-full' : ''}`}>
      <BrandBanner />
      <TopBar />
      {session.admin_without_mfa && (
        <p className="banner" role="alert">
          <span>{t('mfa.banner')}</span> <Link to="/settings?s=security">{t('mfa.bannerAction')} →</Link>
        </p>
      )}
      <PanicBanner />
      <LicenseBanner />
      <div className="body">
        {!full && <SideMenu />}
        <main className="main">
          {!full && <Crumbs />}
          <Outlet />
        </main>
      </div>
      <Palette />
    </div>
  );
}
