// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, type ReactNode } from 'react';
import { applyBranding, barFill, lightFill, logoFor, productName, useBranding, type Branding } from '../lib/brand';
import type { UITheme } from '../lib/themes';

/*
 * The console in the customer's colours (ADR-0104): the product's name and
 * logo in the bars, the banner over every page. Without a branding (the
 * Community build, or nothing set) everything is BastionOS's own.
 */

/** Applies the branding to the document whenever it or the theme changes. */
export function BrandingEffect({ theme }: { theme: UITheme }) {
  const brand = useBranding();
  useEffect(() => {
    applyBranding(theme, brand.data);
  }, [theme, brand.data]);
  return null;
}

/**
 * The product in a bar: the logo made for the bar's fill (the name then
 * only for screen readers: a logo carries its own wordmark), else the name.
 * `upper` writes the name in capitals, as the console's status line does.
 */
export function BrandMark({ theme, upper = false, fallback }: { theme: UITheme; upper?: boolean; fallback?: ReactNode }) {
  const { data } = useBranding();
  const name = productName(data);
  const logo = logoFor(data, lightFill(barFill(theme, data?.accent)));
  if (!logo && !data?.product_name) return <>{fallback ?? (upper ? name.toUpperCase() : name)}</>;
  return (
    <>
      {logo && <img className="brand-logo" src={logo} alt="" aria-hidden="true" />}
      <span className={logo ? 'sr-only' : 'brand-name'}>{upper ? name.toUpperCase() : name}</span>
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
