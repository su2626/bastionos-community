// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Link, useLocation } from 'react-router';
import { useT } from '../lib/i18n';
import type { NavItem, NavState } from '../lib/nav';
import { Icon } from './Icon';

function MenuLink({ item, active, exact, collapsed }: { item: NavItem; active: boolean; exact: boolean; collapsed: boolean }) {
  const t = useT();
  const label = t(item.title);
  return (
    <Link
      to={item.to}
      className={active ? 'active' : undefined}
      aria-current={active ? (exact ? 'page' : 'true') : undefined}
      {...(collapsed ? { 'aria-label': label, title: label } : {})}
      {...(item.newTab ? { target: '_blank', rel: 'noopener', title: `${label} · ${t('terminal.newTab')}` } : {})}
    >
      <Icon id={item.icon} />
      {!collapsed && <span className="lb">{label}</span>}
      {item.count && (
        <span className="nc" aria-label={t('nav.waiting', { n: item.count })}>
          {item.count}
        </span>
      )}
    </Link>
  );
}

/** The menu of the open space: its sections fold to their name; the whole menu folds to its symbols. */
export function SideMenu({ nav }: { nav: NavState }) {
  const t = useT();
  const { space, place, collapsed, shut, fold } = nav;
  return (
    <nav className={`smenu${collapsed ? ' folded' : ''}`} aria-label={t('rail.label')}>
      {space.sections.map((sec, i) => {
        const hidden = !collapsed && shut(sec);
        return (
          <div key={sec.title ?? i} className="sect">
            {sec.title && !collapsed ? (
              <button
                type="button"
                className="cat"
                aria-expanded={!hidden}
                onClick={() => {
                  fold(sec);
                }}
              >
                <Icon id={hidden ? 'right' : 'down'} size={12} />
                {t(sec.title)}
                {hidden && <span className="n">{sec.items.length}</span>}
              </button>
            ) : (
              i > 0 && <div className="gap" />
            )}
            {!hidden && sec.items.map((item) => <MenuLink key={item.to} item={item} active={place?.item === item} exact={place?.exact === true && place.page.to === item.to} collapsed={collapsed} />)}
          </div>
        );
      })}
    </nav>
  );
}

/** The pages that share the open entry of the menu, as tabs under the title. */
export function PageTabs({ nav }: { nav: NavState }) {
  const t = useT();
  const { pathname } = useLocation();
  const { place } = nav;
  if (!place?.item.tabs?.some((x) => x.to === pathname)) return null;
  return (
    <nav className="ptabs" aria-label={t('nav.related')}>
      {place.item.tabs.map((x) => (
        <Link key={x.to} to={x.to} className={x === place.page ? 'on' : undefined} aria-current={x === place.page ? 'page' : undefined}>
          {t(x.label)}
        </Link>
      ))}
    </nav>
  );
}
