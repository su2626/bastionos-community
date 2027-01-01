// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect } from 'react';
import { applyBranding, logoFor, productName, useBranding, type Branding } from '../lib/brand';
import { modeOf, type UITheme } from '../lib/themes';

/*
 * The console in the customer's colours (ADR-0104): the product's name and
 * logo in the bars, the banner over every page. Without a branding (the
 * Community build, or nothing set) everything is BastionOS's own.
 */

/** Applies the branding to the document whenever it or the theme changes. */
export function BrandingEffect({ theme }: { theme: UITheme }) {
  const brand = useBranding();
  useEffect(() => {
    applyBranding(modeOf(theme), brand.data);
  }, [theme, brand.data]);
  return null;
}

/**
 * The product in the top bar: the logo made for the bar's background (the
 * name then only for screen readers: a logo carries its own wordmark),
 * else the name behind its mark.
 */
export function BrandMark({ theme }: { theme: UITheme }) {
  const { data } = useBranding();
  const name = productName(data);
  const logo = logoFor(data, modeOf(theme) === 'light');
  return (
    <>
      {logo ? <img className="brand-logo" src={logo} alt="" aria-hidden="true" /> : <i className="brand-bar" aria-hidden="true" />}
      <span className={logo ? 'sr-only' : 'brand-name'}>{name}</span>
    </>
  );
}

/** The installation's banner: over every page, and on the sign-in page. */
export function BrandBanner({ branding }: { branding?: Branding | undefined }) {
  const q = useBranding();
  const b = branding ?? q.data;
  if (!b?.banner) return null;
  return (
    <div className={`brand-banner ${b.banner.level}`} role="note">
      {b.banner.text}
    </div>
  );
}
