// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { Link, useNavigate } from 'react-router';
import { useT } from '../lib/i18n';
import type { NavState } from '../lib/nav';
import { useLogout, useSession, useUpdatePreferences } from '../lib/session';
import { askShortcuts } from '../lib/shortcuts';
import { modeOf, THEME_OF_MODE } from '../lib/themes';
import { BrandMark } from './Brand';
import { Icon, IconBtn } from './Icon';
import { PaletteButton } from './Palette';
import { Pop } from './Pop';
import { UpdateChip } from './UpdateNotice';

/** The product, leading home. */
export function BrandLink() {
  const { session } = useSession();
  return (
    <Link className="brand" to="/">
      <BrandMark theme={session.preferences.ui_theme} />
    </Link>
  );
}

/** The organization worked in; a choice when there are several. */
export function OrgPick() {
  const t = useT();
  const { orgs, org, setOrg } = useSession();
  if (orgs.length < 2)
    return (
      <span className="tq still" title={t('cls.org')}>
        <Icon id="orgs" size={15} />
        <span className="lb">{org ? org.display_name || org.slug : t('status.noOrg')}</span>
      </span>
    );
  return (
    <label className="tq" title={t('cls.org')}>
      <Icon id="orgs" size={15} />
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
  );
}

/** Dark or light, at once and saved for the user. */
export function ModeButton() {
  const t = useT();
  const { session } = useSession();
  const update = useUpdatePreferences();
  const dark = modeOf(session.preferences.ui_theme) === 'dark';
  return (
    <IconBtn
      id="half"
      label={t(dark ? 'theme.toLight' : 'theme.toDark')}
      disabled={update.isPending}
      onClick={() => {
        update.mutate({ ui_theme: THEME_OF_MODE[dark ? 'light' : 'dark'] });
      }}
    />
  );
}

/** The user: settings, dark or light, shortcuts, sign out. */
export function UserMenu({ compact = false }: { compact?: boolean }) {
  const t = useT();
  const { session } = useSession();
  const logout = useLogout();
  const navigate = useNavigate();
  const name = session.user.display_name || session.user.username;
  return (
    <Pop
      label={t('nav.account')}
      button={({ open, toggle }) => (
        <button type="button" className={compact ? 'ib' : 'tq'} title={name} aria-label={`${t('nav.account')} · ${name}`} aria-expanded={open} onClick={toggle}>
          <Icon id="users" size={compact ? 16 : 15} />
          {!compact && <span className="lb">{name}</span>}
        </button>
      )}
    >
      {(close) => (
        <>
          {compact && <p className="pop-name">{name}</p>}
          <div className="pop-row">
            <Link className="ib" to="/settings" title={t('cls.settings')} aria-label={t('cls.settings')} onClick={close}>
              <Icon id="settings" />
            </Link>
            <ModeButton />
            <IconBtn
              id="keys"
              label={t('nav.shortcuts')}
              onClick={() => {
                close();
                askShortcuts();
              }}
            />
            <IconBtn
              id="power"
              label={t('nav.logout')}
              onClick={() => {
                logout.mutate(undefined, {
                  onSettled: () => {
                    void navigate('/login');
                  },
                });
              }}
            />
          </div>
        </>
      )}
    </Pop>
  );
}

/** The bar on top of every page: product, spaces, search, organization, user. */
export function TopBar({ nav }: { nav: NavState }) {
  const t = useT();
  const { spaces, space, open, collapsed, toggle } = nav;
  return (
    <header className={`topbar${collapsed ? ' folded' : ''}`}>
      <div className="tb-brand">
        <BrandLink />
        <IconBtn id="side" label={t('nav.fold')} aria-expanded={!collapsed} onClick={toggle} />
      </div>
      {spaces.length > 1 && (
        <div className="tb-spaces" role="group" aria-label={t('nav.spaces')}>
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
              <Icon id={s.icon} size={15} />
              <span className="lb">{t(s.title)}</span>
            </button>
          ))}
        </div>
      )}
      <div className="tb-end">
        <UpdateChip />
        <PaletteButton />
        <OrgPick />
        <UserMenu />
      </div>
    </header>
  );
}
