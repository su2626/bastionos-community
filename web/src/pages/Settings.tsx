// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useId, useState } from 'react';
import { useSearchParams } from 'react-router';
import { CodeForm, KeyError, RecoveryCodes, TOTPSetup } from '../components/MFA';
import { ErrorLine, Loading } from '../components/ui';
import { LANGS, useDateFormat, useT } from '../lib/i18n';
import {
  useAddSecurityKey,
  useDisableTOTP,
  useMFAStatus,
  useRegenerateRecoveryCodes,
  useRemoveSecurityKey,
  useSecurityKeys,
  type MFAStatus,
} from '../lib/mfa';
import { webauthnSupported } from '../lib/webauthn';
import { useSession, useUpdatePreferences, type Preferences } from '../lib/session';
import { THEME_SURFACES } from '../lib/brand';
import { modeOf, TERMINAL_THEMES, THEME_OF_MODE, UI_MODES } from '../lib/themes';
import { ApiTokensSection } from './SettingsApiTokens';
import { InstallationSection } from './SettingsInstallation';
import { MailSection } from './SettingsMail';
import { RadiusSection } from './SettingsRadius';
import { RecordingStorageSection } from './SettingsRecordingStorage';
import { SshKeysSection } from './SettingsSshKeys';
import { TimeSection } from './SettingsTime';

const SAMPLE_USER = 'root@web-01';

/**
 * Security keys and passkeys (ADR-0056): added with a current code of the
 * app, listed with their last use, removed one by one.
 */
function SecurityKeysSection({ st }: { st: MFAStatus }) {
  const t = useT();
  const fmt = useDateFormat();
  const supported = webauthnSupported();
  const available = st.webauthn_available && supported;
  const keys = useSecurityKeys(available);
  const add = useAddSecurityKey();
  const remove = useRemoveSecurityKey();
  const [name, setName] = useState('');
  const nameId = useId();
  const items = keys.data?.items ?? [];
  return (
    <div className="security-keys">
      <div className="sec">
        <b>{t('mfa.keys')}</b> {available ? t('mfa.keysCount', { n: String(items.length) }) : ''}
      </div>
      <p className="f">{t('mfa.keysIntro')}</p>
      {st.security_key_required && <p className="f">{t('mfa.keysMandatory')}</p>}
      {!st.webauthn_available ? (
        <p className="f">{t('mfa.keysOff')}</p>
      ) : !supported ? (
        <p className="f">{t('mfa.keysUnsupported')}</p>
      ) : (
        <>
          {keys.isError && <ErrorLine error={keys.error} />}
          {keys.isSuccess && items.length === 0 && <p className="d">{t('mfa.keysNone')}</p>}
          {items.length > 0 && (
            <ul className="key-list" aria-label={t('mfa.keys')}>
              {items.map((k) => (
                <li key={k.id} className="set">
                  <span>{k.name}</span>
                  <span className="d">
                    {t('mfa.keyAdded', { at: fmt.dateTime(k.created_at) })} ·{' '}
                    {k.last_used_at ? t('mfa.keyUsed', { at: fmt.dateTime(k.last_used_at) }) : t('mfa.keyNever')}
                  </span>
                  <button
                    type="button"
                    className="btn r"
                    aria-label={t('mfa.keyRemoveLabel', { name: k.name })}
                    disabled={remove.isPending}
                    onClick={() => {
                      remove.mutate(k.id);
                    }}
                  >
                    {t('mfa.keyRemove')}
                  </button>
                </li>
              ))}
            </ul>
          )}
          {remove.isError && <ErrorLine error={remove.error} />}
          {items.length < 10 && (
            <>
              <div className="code-form">
                <label htmlFor={nameId} className="d">
                  {t('mfa.keyName')}
                </label>
                <input
                  id={nameId}
                  className="in"
                  maxLength={64}
                  placeholder={t('mfa.keyDefaultName')}
                  value={name}
                  onChange={(e) => {
                    setName(e.target.value);
                  }}
                />
              </div>
              <CodeForm
                label={t('mfa.keyAdd')}
                submit={t('mfa.keyAddGo')}
                pending={add.isPending}
                error={null}
                onSubmit={(code) => {
                  add.mutate(
                    { code, name: name.trim() || t('mfa.keyDefaultName') },
                    {
                      onSuccess: () => {
                        setName('');
                      },
                    },
                  );
                }}
              />
              <KeyError error={add.error} />
            </>
          )}
        </>
      )}
    </div>
  );
}

/** The caller's second factor: set up, recovery codes, removal (ADR-0022). */
function SecuritySection() {
  const t = useT();
  const fmt = useDateFormat();
  const status = useMFAStatus();
  const regenerate = useRegenerateRecoveryCodes();
  const disable = useDisableTOTP();
  const [codes, setCodes] = useState<string[] | null>(null);
  if (status.isPending) return <Loading />;
  if (status.isError) return <ErrorLine error={status.error} />;
  const st = status.data;
  if (codes) {
    return (
      <div>
        <div className="sec">
          <b>{t('mfa.codesTitle')}</b>
        </div>
        <RecoveryCodes codes={codes} onDone={() => { setCodes(null); }} />
      </div>
    );
  }
  if (!st.totp) {
    return (
      <div>
        <div className="sec">
          <b>{t('mfa.app')}</b> {t('mfa.none')}
        </div>
        {st.radius ? (
          <p className="callout">{t('mfa.radiusInUse')}</p>
        ) : (
          st.required && <p className="callout">{t('mfa.enrolRequired')}</p>
        )}
        <TOTPSetup signingIn={false} onCodes={setCodes} />
      </div>
    );
  }
  return (
    <div>
      <div className="sec">
        <b>{t('mfa.app')}</b> {t('mfa.since', { at: st.confirmed_at ? fmt.dateTime(st.confirmed_at) : '—' })}
      </div>
      <div className="set">
        <span className="d">{t('mfa.codesTitle')}</span>
        <span className={st.recovery_codes_left < 3 ? 'bad' : ''}>{t('mfa.codesLeft', { n: String(st.recovery_codes_left) })}</span>
      </div>
      <CodeForm
        label={t('mfa.regenerate')}
        submit={t('mfa.regenerateGo')}
        pending={regenerate.isPending}
        error={regenerate.error}
        onSubmit={(code) => {
          regenerate.mutate(code, { onSuccess: (r) => { setCodes(r.recovery_codes); } });
        }}
      />
      <SecurityKeysSection st={st} />
      {st.required ? (
        <p className="f">{t('mfa.mandatory')}</p>
      ) : (
        <CodeForm
          label={t('mfa.remove')}
          submit={t('mfa.removeGo')}
          danger
          pending={disable.isPending}
          error={disable.error}
          onSubmit={(code) => {
            disable.mutate(code);
          }}
        />
      )}
    </div>
  );
}

const SECTIONS = ['appearance', 'security', 'sshkeys', 'tokens', 'installation', 'time', 'mail', 'recordings', 'radius'] as const;
type Section = (typeof SECTIONS)[number];

/**
 * Settings: appearance (themes, language), security (second factor), SSH
 * keys (ADR-0161), API tokens (ADR-0141) and,
 * for those who see panic mode, the installation's settings (ADR-0047);
 * for those who see the users, RADIUS as the second factor (ADR-0102);
 * for those who see the hosts' settings, their NTP sources (ADR-0156), the
 * e-mail relay (ADR-0157) and the storage of recordings (ADR-0166).
 */
const MODE_LABELS = { dark: 'theme.dark', light: 'theme.light' } as const;

export function SettingsPage() {
  const t = useT();
  const { session, permissions } = useSession();
  const prefs = session.preferences;
  const update = useUpdatePreferences();
  const [params, setParams] = useSearchParams();
  const sections = SECTIONS.filter(
    (s) =>
      (s !== 'installation' || permissions.has('installation:panic:read')) &&
      (s !== 'radius' || permissions.has('installation:users:read')) &&
      (s !== 'time' || permissions.has('installation:system:read')) &&
      (s !== 'mail' || permissions.has('installation:system:read')) &&
      (s !== 'recordings' || permissions.has('installation:system:read')),
  );
  const section: Section = sections.find((s) => s === params.get('s')) ?? 'appearance';
  const set = (up: Partial<Preferences>) => {
    update.mutate(up);
  };
  return (
    <>
      <div className="head">
        <h1>{t('settings.title')}</h1>
        <span className="d">{t(`settings.${section}`)}</span>
      </div>
      <div className="settings">
        <nav className="side" aria-label={t('settings.sections')}>
          {sections.map((s) => (
            <button
              key={s}
              type="button"
              className={s === section ? 'on' : ''}
              aria-current={s === section ? 'page' : undefined}
              onClick={() => {
                setParams(s === 'appearance' ? {} : { s }, { replace: true });
              }}
            >
              {t(`settings.${s}`)}
            </button>
          ))}
        </nav>
        {section === 'installation' ? (
          <section className="settings-body">
            <InstallationSection />
          </section>
        ) : section === 'time' ? (
          <section className="settings-body">
            <TimeSection />
          </section>
        ) : section === 'mail' ? (
          <section className="settings-body">
            <MailSection />
          </section>
        ) : section === 'recordings' ? (
          <section className="settings-body">
            <RecordingStorageSection />
          </section>
        ) : section === 'radius' ? (
          <section className="settings-body">
            <RadiusSection />
          </section>
        ) : section === 'sshkeys' ? (
          <section className="settings-body">
            <SshKeysSection />
          </section>
        ) : section === 'tokens' ? (
          <section className="settings-body">
            <ApiTokensSection />
          </section>
        ) : section === 'security' ? (
          <section className="settings-body">
            <SecuritySection />
          </section>
        ) : (
        <section className="settings-body">
          {update.isError && <ErrorLine error={update.error} />}
          <div>
            <div className="sec">
              <b>{t('settings.uiTheme')}</b> {t('settings.uiThemeHint')}
            </div>
            <div className="thg" role="radiogroup" aria-label={t('settings.uiTheme')}>
              {UI_MODES.map((mode) => {
                const c = THEME_SURFACES[mode];
                return (
                  <button
                    key={mode}
                    type="button"
                    role="radio"
                    className="tho"
                    aria-checked={modeOf(prefs.ui_theme) === mode}
                    onClick={() => { set({ ui_theme: THEME_OF_MODE[mode] }); }}
                  >
                    <span className="mini" style={{ background: c.bg, color: c.fg }}>
                      <span className="bar" style={{ background: c.surfaces[1], borderBottomColor: c.surfaces[3] }}>
                        <i style={{ background: c.hi }} />
                        BastionOS
                      </span>
                      <span className="r">web-01</span>
                      <span className="r" style={{ background: c.surfaces[3] }}>db-01</span>
                    </span>
                    <span className="lbl">
                      <span className="b">{t(MODE_LABELS[mode])}</span>
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
          <div>
            <div className="sec">
              <b>{t('settings.terminalTheme')}</b> {t('settings.terminalThemeHint')}
            </div>
            <div className="thg" role="radiogroup" aria-label={t('settings.terminalTheme')}>
              {TERMINAL_THEMES.map((th) => (
                <button
                  key={th.id}
                  type="button"
                  role="radio"
                  className="tho"
                  aria-checked={prefs.terminal_theme === th.id}
                  onClick={() => { set({ terminal_theme: th.id }); }}
                >
                  <span className="termini" style={{ background: th.bg, color: th.fg }}>
                    <b style={{ color: th.ansi[10] }}>{SAMPLE_USER}</b>:<b style={{ color: th.ansi[12] }}>~</b># ls /etc{'\n'}
                    <b style={{ color: th.ansi[12] }}>ssh</b> <span style={{ color: th.ansi[6] }}>localtime</span>{' '}
                    <b style={{ color: th.ansi[10] }}>run.sh</b> <span style={{ color: th.ansi[5] }}>logo.png</span>
                    {'\n'}
                    <span style={{ color: th.red }}>✖ {t('settings.sampleBlocked')}</span>
                    {'\n'}
                    <span style={{ color: th.dim }}># {t('settings.sampleRecorded')}</span>
                    {'\n'}
                    <span className="swatches" aria-hidden="true">
                      {th.ansi.map((c, i) => (
                        // The 16 ANSI colours, in their fixed order.
                        <span key={i} style={{ background: c }} />
                      ))}
                    </span>
                  </span>
                  <span className="lbl">
                    <span className="b">{t(`term.${th.id}`)}</span>
                  </span>
                </button>
              ))}
            </div>
          </div>
          <div>
            <div className="sec">
              <b>{t('settings.display')}</b>
            </div>
            <div className="set">
              <span className="d">{t('settings.language')}</span>
              <span className="tabs" role="radiogroup" aria-label={t('settings.language')}>
                {(['auto', ...LANGS] as const).map((l) => (
                  <button
                    key={l}
                    type="button"
                    role="radio"
                    aria-checked={prefs.locale === l}
                    className={`tab${prefs.locale === l ? ' on' : ''}`}
                    onClick={() => { set({ locale: l }); }}
                  >
                    {t(`locale.${l}`)}
                  </button>
                ))}
              </span>
            </div>
            <div className="set">
              <span className="d">{t('settings.suggest')}</span>
              <span className="tabs" role="radiogroup" aria-label={t('settings.suggest')}>
                {([true, false] as const).map((on) => (
                  <button
                    key={String(on)}
                    type="button"
                    role="radio"
                    aria-checked={prefs.terminal_suggestions === on}
                    className={`tab${prefs.terminal_suggestions === on ? ' on' : ''}`}
                    onClick={() => { set({ terminal_suggestions: on }); }}
                  >
                    {t(on ? 'settings.suggestOn' : 'settings.suggestOff')}
                  </button>
                ))}
              </span>
            </div>
            <p className="f">{t('settings.suggestHint')}</p>
          </div>
          <p className="f">{t('settings.stored')}</p>
        </section>
        )}
      </div>
    </>
  );
}
