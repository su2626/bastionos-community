// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useId, useState, type ChangeEvent } from 'react';
import { ErrorLine, Loading } from '../components/ui';
import {
  applyBranding,
  brandTokens,
  contrast,
  currentTheme,
  MAX_FAVICON_BYTES,
  MAX_LOGO_BYTES,
  parseHex,
  PRODUCT,
  readDataURI,
  THEME_SURFACES,
  useBranding,
  useResetBranding,
  useSetBranding,
  type BannerLevel,
  type Branding,
  type BrandingUpdate,
} from '../lib/brand';
import { useT } from '../lib/i18n';
import { useLicense } from '../lib/license';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import type { UITheme } from '../lib/themes';

/*
 * The console in the customer's colours (ADR-0104), Enterprise Basic: the
 * name, the logos and the favicon, the accent, the sign-in page's message
 * and a banner. The accent is shown live while it is edited; each theme
 * gets the shades of it that keep text readable, and the table says so.
 */

interface Draft {
  product_name: string;
  accent: string;
  logo: string;
  logo_dark: string;
  favicon: string;
  login_message: string;
  banner_text: string;
  banner_level: BannerLevel;
}

function draftOf(b: Branding | undefined): Draft {
  return {
    product_name: b?.product_name ?? '',
    accent: b?.accent ?? '',
    logo: b?.logo ?? '',
    logo_dark: b?.logo_dark ?? '',
    favicon: b?.favicon ?? '',
    login_message: b?.login_message ?? '',
    banner_text: b?.banner?.text ?? '',
    banner_level: b?.banner?.level ?? 'info',
  };
}

function updateOf(d: Draft): BrandingUpdate {
  const out: BrandingUpdate = {};
  const set = <K extends keyof BrandingUpdate>(k: K, v: BrandingUpdate[K] | '') => {
    if (v !== '' && v !== undefined) out[k] = v;
  };
  set('product_name', d.product_name.trim());
  set('accent', d.accent);
  set('logo', d.logo);
  set('logo_dark', d.logo_dark);
  set('favicon', d.favicon);
  set('login_message', d.login_message.trim());
  if (d.banner_text.trim()) {
    out.banner_text = d.banner_text.trim();
    out.banner_level = d.banner_level;
  }
  return out;
}

/** An image of the branding: a preview on its background, a file to pick, removal. */
function ImageField({
  id,
  label,
  hint,
  value,
  max,
  accept,
  dark,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  hint: string;
  value: string;
  max: number;
  accept: string;
  dark: boolean;
  disabled: boolean;
  onChange: (v: string) => void;
}) {
  const t = useT();
  const [error, setError] = useState<Key | null>(null);
  const pick = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > max) {
      setError('brand.tooLarge');
      return;
    }
    setError(null);
    void readDataURI(file).then(onChange, () => {
      setError('brand.unreadable');
    });
  };
  return (
    <>
      <label htmlFor={id} className="d">
        {label}
      </label>
      <div className="brand-img">
        <div className={`brand-img-view${dark ? ' dark' : ''}`}>
          {value ? <img src={value} alt={label} /> : <span className="f">{t('brand.none')}</span>}
        </div>
        <div className="brand-img-act">
          <input id={id} type="file" accept={accept} disabled={disabled} onChange={pick} />
          {value && (
            <button type="button" className="btn" disabled={disabled} onClick={() => { onChange(''); }}>
              {t('brand.remove')}
            </button>
          )}
          <span className="f">{hint}</span>
          {error && <span className="bad">{t(error, { kib: String(max / 1024) })}</span>}
        </div>
      </div>
    </>
  );
}

const THEME_LABELS: [UITheme, Key][] = [
  ['amber', 'brand.th.amber'],
  ['slate', 'brand.th.slate'],
  ['phosphor', 'brand.th.phosphor'],
  ['paper', 'brand.th.paper'],
  ['classic', 'brand.th.classic'],
  ['classic-dark', 'brand.th.classicDark'],
];

const ratio = (n: number) => `${n.toFixed(1).replace('.', ',')}:1`;

/** What the accent becomes in each theme, and how well it reads. */
function ContrastTable({ accent }: { accent: string }) {
  const t = useT();
  return (
    <table className="brand-contrast">
      <caption className="sr-only">{t('brand.contrastCaption')}</caption>
      <thead>
        <tr>
          <th scope="col">{t('brand.theme')}</th>
          <th scope="col">{t('brand.textOnPage')}</th>
          <th scope="col">{t('brand.textOnAccent')}</th>
          <th scope="col">{t('brand.shade')}</th>
        </tr>
      </thead>
      <tbody>
        {THEME_LABELS.map(([id, label]) => {
          const th = THEME_SURFACES[id];
          if (!th) return null;
          const tk = brandTokens(id, accent);
          const hi = tk['--hi'] ?? th.hi;
          const onHi = tk['--on-hi'] ?? th.ink;
          const fill = tk['--top'] ?? hi;
          const onFill = tk['--top-fg'] ?? onHi;
          const page = Math.min(...th.surfaces.map((s) => contrast(hi, s)));
          const bar = contrast(onFill, fill);
          return (
            <tr key={id}>
              <th scope="row">{t(label)}</th>
              <td>
                <span className="brand-sw" style={{ background: th.bg, color: hi }}>
                  Aa
                </span>{' '}
                <span className={page >= 4.5 ? 'go' : 'bad'}>{ratio(page)}</span>
              </td>
              <td>
                <span className="brand-sw" style={{ background: fill, color: onFill }}>
                  Aa
                </span>{' '}
                <span className={bar >= 4.5 ? 'go' : 'bad'}>{ratio(bar)}</span>
              </td>
              <td>
                <code>{hi}</code> {hi !== accent && <span className="f">{t('brand.adjusted')}</span>}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

/** Installation › Branding (ADR-0104). */
export function BrandingPage() {
  const t = useT();
  const { permissions, session } = useSession();
  const canWrite = permissions.has('installation:branding:write');
  const license = useLicense(permissions.has('installation:license:read'));
  const saved = useBranding();
  const save = useSetBranding();
  const reset = useResetBranding();
  const [draft, setDraft] = useState<Draft | null>(null);
  const [confirm, setConfirm] = useState(false);
  const ids = { name: useId(), accent: useId(), accentHex: useId(), logo: useId(), logoDark: useId(), favicon: useId(), motd: useId(), banner: useId() };
  const d = draft ?? draftOf(saved.data);
  const theme = session.preferences.ui_theme;
  // Closed by the license (or never opened): readable, and only reset.
  const open = !license.data || license.data.features.includes('branding');
  const locked = !canWrite || !open;
  const accentOk = d.accent === '' || parseHex(d.accent) !== undefined;

  // The accent, live, while it is edited; the saved one again after.
  const client = useQueryClient();
  useEffect(() => {
    if (!draft || !accentOk) return undefined;
    const base: Branding = { ...(saved.data ?? { customized: false }) };
    delete base.accent;
    applyBranding(theme, draft.accent ? { ...base, accent: draft.accent } : base);
    return () => {
      applyBranding(currentTheme(), client.getQueryData<Branding>(['branding']));
    };
  }, [draft, accentOk, theme, saved.data, client]);

  if (saved.isPending) return <Loading />;
  if (saved.isError) return <ErrorLine error={saved.error} />;
  const set = (up: Partial<Draft>) => {
    setDraft({ ...d, ...up });
  };
  const dirty = draft !== null && JSON.stringify(updateOf(draft)) !== JSON.stringify(updateOf(draftOf(saved.data)));

  return (
    <>
      <div className="head">
        <h1>{t('brand.title')}</h1>
        <span className="d">{t('brand.subtitle')}</span>
      </div>
      <div className="pad brand-page">
        {!open && <p className="callout">{saved.data.customized ? t('brand.closedKept') : t('brand.closed')}</p>}
        {!canWrite && <p className="f">{t('brand.readOnly')}</p>}
        <form
          className="form"
          aria-label={t('brand.title')}
          onSubmit={(e) => {
            e.preventDefault();
            if (!accentOk) return;
            save.mutate(updateOf(d), {
              onSuccess: () => {
                setDraft(null);
              },
            });
          }}
        >
          <fieldset className="part" disabled={locked}>
            <div className="full sec">
              <b>{t('brand.identity')}</b>
            </div>
            <label htmlFor={ids.name} className="d">
              {t('brand.name')}
            </label>
            <div>
              <input id={ids.name} className="box" maxLength={40} placeholder={PRODUCT} value={d.product_name} onChange={(e) => { set({ product_name: e.target.value }); }} />
              <p className="f">{t('brand.nameHint')}</p>
            </div>
            <ImageField id={ids.logo} label={t('brand.logo')} hint={t('brand.logoHint')} value={d.logo} max={MAX_LOGO_BYTES} accept="image/png,image/jpeg,image/webp,image/svg+xml" dark={false} disabled={locked} onChange={(v) => { set({ logo: v }); }} />
            <ImageField id={ids.logoDark} label={t('brand.logoDark')} hint={t('brand.logoDarkHint')} value={d.logo_dark} max={MAX_LOGO_BYTES} accept="image/png,image/jpeg,image/webp,image/svg+xml" dark disabled={locked} onChange={(v) => { set({ logo_dark: v }); }} />
            <ImageField id={ids.favicon} label={t('brand.favicon')} hint={t('brand.faviconHint')} value={d.favicon} max={MAX_FAVICON_BYTES} accept="image/png,image/svg+xml,image/x-icon,image/vnd.microsoft.icon,.ico" dark={false} disabled={locked} onChange={(v) => { set({ favicon: v }); }} />

            <div className="full sec">
              <b>{t('brand.colour')}</b>
            </div>
            <label htmlFor={ids.accentHex} className="d">
              {t('brand.accent')}
            </label>
            <div className="brand-accent">
              <input id={ids.accent} type="color" aria-label={t('brand.accentPick')} value={parseHex(d.accent) ? d.accent : '#e8a53a'} onChange={(e) => { set({ accent: e.target.value.toLowerCase() }); }} />
              <input id={ids.accentHex} className="box code" maxLength={7} placeholder="#e8a53a" spellCheck={false} value={d.accent} onChange={(e) => { set({ accent: e.target.value.trim().toLowerCase() }); }} />
              {d.accent && (
                <button type="button" className="btn" onClick={() => { set({ accent: '' }); }}>
                  {t('brand.accentDefault')}
                </button>
              )}
              {!accentOk && <span className="bad">{t('brand.accentInvalid')}</span>}
            </div>
            <div className="full">
              <p className="f">{t('brand.accentHint')}</p>
              {d.accent && accentOk && <ContrastTable accent={d.accent} />}
            </div>

            <div className="full sec">
              <b>{t('brand.login')}</b>
            </div>
            <label htmlFor={ids.motd} className="d">
              {t('brand.motd')}
            </label>
            <div>
              <textarea id={ids.motd} className="box" rows={3} maxLength={600} placeholder={t('login.motd')} value={d.login_message} onChange={(e) => { set({ login_message: e.target.value }); }} />
            </div>

            <div className="full sec">
              <b>{t('brand.banner')}</b>
            </div>
            <label htmlFor={ids.banner} className="d">
              {t('brand.bannerText')}
            </label>
            <div>
              <input id={ids.banner} className="box" maxLength={160} placeholder={t('brand.bannerPlaceholder')} value={d.banner_text} onChange={(e) => { set({ banner_text: e.target.value }); }} />
              <p className="f">{t('brand.bannerHint')}</p>
            </div>
            <span className="d">{t('brand.bannerLevel')}</span>
            <div className="seg-tabs brand-levels" role="group" aria-label={t('brand.bannerLevel')}>
              {(['info', 'warning', 'critical'] as const).map((l) => (
                <button key={l} type="button" className="seg" aria-pressed={d.banner_level === l} onClick={() => { set({ banner_level: l }); }}>
                  {t(`brand.level.${l}`)}
                </button>
              ))}
            </div>
            {d.banner_text.trim() && (
              <div className="full">
                <div className={`brand-banner ${d.banner_level}`} role="note" aria-label={t('brand.preview')}>
                  {d.banner_text.trim()}
                </div>
              </div>
            )}
          </fieldset>
          {canWrite && (
            <div className="full actions">
              {open && (
                <button type="submit" className="btn pri" disabled={save.isPending || !dirty || !accentOk}>
                  {t('common.save')}
                </button>
              )}
              {dirty && (
                <button type="button" className="btn" onClick={() => { setDraft(null); }}>
                  {t('brand.discard')}
                </button>
              )}
              {saved.data.customized &&
                (confirm ? (
                  <>
                    <span>{t('brand.resetConfirm')}</span>
                    <button
                      type="button"
                      className="btn"
                      disabled={reset.isPending}
                      onClick={() => {
                        reset.mutate(undefined, {
                          onSettled: () => {
                            setConfirm(false);
                            setDraft(null);
                          },
                        });
                      }}
                    >
                      {t('brand.resetGo')}
                    </button>
                    <button type="button" className="btn" onClick={() => { setConfirm(false); }}>
                      {t('common.cancel')}
                    </button>
                  </>
                ) : (
                  <button type="button" className="btn r" onClick={() => { setConfirm(true); }}>
                    {t('brand.reset')}
                  </button>
                ))}
            </div>
          )}
        </form>
        {save.isError && <ErrorLine error={save.error} />}
        {reset.isError && <ErrorLine error={reset.error} />}
      </div>
    </>
  );
}
