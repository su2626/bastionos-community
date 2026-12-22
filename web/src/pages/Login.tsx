// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useId, useState, type SyntheticEvent } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Navigate, useLocation, useNavigate, useSearchParams } from 'react-router';
import { BrandBanner } from '../components/Brand';
import { Clock } from '../components/Clock';
import { currentTheme, logoFor, PRODUCT, THEME_SURFACES, luminance, useBranding } from '../lib/brand';
import { CodeForm, KeyError, RecoveryCodes, TOTPSetup } from '../components/MFA';
import { ApiError } from '../lib/http';
import { LANGS, useT, type Lang } from '../lib/i18n';
import { useAddSecurityKey, useMFAStatus, useSecurityKeySignIn, useVerifySecondFactor } from '../lib/mfa';
import { webauthnSupported } from '../lib/webauthn';
import { useLogin, useLogout, useSessionQuery, type SessionInfo } from '../lib/session';
import { ssoError, startURL, useLoginProviders } from '../lib/sso';
import { useMySignInReview } from '../lib/signIn';

const LOGO = `┏┓ ┏┓ ┏┓ ━┳━ ┳ ┏┓ ┏┓┓  ┏┓ ┏┓
┣┫ ┣┫ ┗┓  ┃  ┃ ┃┃ ┃┃┃  ┃┃ ┗┓
┗┛ ┛┗ ┗┛  ┻  ┻ ┗┛ ┛┗┛  ┗┛ ┗┛`;

function errorKey(e: unknown) {
  if (e instanceof ApiError) {
    if (e.code === 'INVALID_CREDENTIALS') return 'login.invalid' as const;
    if (e.code === 'RATE_LIMITED') return minutesLeft(e) > 1 ? ('login.rateLimitedMinutes' as const) : ('login.rateLimited' as const);
  }
  return 'login.unavailable' as const;
}

/** The wait of a username held after its failures, as the server says it ("Retry in 4 minutes."). */
function minutesLeft(e: unknown): number {
  const m = e instanceof ApiError ? /(\d+) minutes/.exec(e.detail ?? '') : null;
  return m ? Number(m[1]) : 1;
}

/**
 * The first security key of an administrator who must use one (ADR-0062):
 * the session, opened with a code of the app, can do nothing else.
 */
function FirstKey({ available }: { available: boolean }) {
  const t = useT();
  const add = useAddSecurityKey();
  const [name, setName] = useState('');
  const nameId = useId();
  if (!available) return <p className="callout bad">{t('mfa.keyRequiredOff')}</p>;
  return (
    <>
      <p className="callout">{t('mfa.keyRequired')}</p>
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
          add.mutate({ code, name: name.trim() || t('mfa.keyDefaultName') });
        }}
      />
      <KeyError error={add.error} />
    </>
  );
}

/**
 * The second step of a sign-in (ADR-0022): a code of the app, or setting up
 * the app when an administrator has none yet. Leaving signs out.
 */
/**
 * A sign-in held by a review rule (ADR-0137): waits for a reviewer, then
 * goes on by itself once the session is complete.
 */
function ApprovalStep({ session }: { session: SessionInfo }) {
  const t = useT();
  const logout = useLogout();
  const qc = useQueryClient();
  const review = useMySignInReview(true);
  const r = review.data;
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => { setNow(Date.now()); }, 1000);
    return () => { window.clearInterval(id); };
  }, []);
  useEffect(() => {
    if (r?.status === 'approved') void qc.invalidateQueries({ queryKey: ['session'] });
  }, [r?.status, qc]);
  const s = r ? Math.max(0, Math.round((Date.parse(r.expires_at) - now) / 1000)) : 0;
  return (
    <div className="frm" role="group" aria-label={t('srev.wait')}>
      <div className="sec">
        <b>{t('srev.wait')}</b>
      </div>
      {r?.status === 'pending' && (
        <p className="callout" role="status">
          {t('srev.waiting')} <span className="num">{`${String(Math.floor(s / 60))}:${String(s % 60).padStart(2, '0')}`}</span>
        </p>
      )}
      {r?.status === 'approved' && <p className="callout go" role="status">{t('srev.approved', { user: r.decided_by_username ?? '' })}</p>}
      {r?.status === 'denied' && (
        <p className="callout bad" role="alert">
          {t('srev.denied', { user: r.decided_by_username ?? '' })}
          {r.comment && <span className="f"> · {r.comment}</span>}
        </p>
      )}
      {r?.status === 'expired' && <p className="callout bad" role="alert">{t('srev.expired')}</p>}
      {review.isError && <p className="callout bad">{t('login.unavailable')}</p>}
      <div className="actions">
        <span className="d">{session.user.username}</span>
        <button type="button" className="btn r" onClick={() => { logout.mutate(); }}>
          {t('mfa.cancel')}
        </button>
      </div>
    </div>
  );
}

function SecondStep({ session, onCodes }: { session: SessionInfo; onCodes: (c: string[]) => void }) {
  if (session.mfa_state === 'approval') return <ApprovalStep session={session} />;
  return <FactorStep session={session} onCodes={onCodes} />;
}

function FactorStep({ session, onCodes }: { session: SessionInfo; onCodes: (c: string[]) => void }) {
  const t = useT();
  const verify = useVerifySecondFactor();
  const status = useMFAStatus();
  const withKey = useSecurityKeySignIn();
  const logout = useLogout();
  const keys =
    session.mfa_state === 'verify' && status.data?.webauthn_available === true && status.data.security_keys > 0 && webauthnSupported();
  const cancel = (
    <div className="actions">
      <span className="d">{session.user.username}</span>
      <button
        type="button"
        className="btn r"
        onClick={() => {
          logout.mutate();
        }}
      >
        {t('mfa.cancel')}
      </button>
    </div>
  );
  if (session.mfa_state === 'verify') {
    return (
      <div className="frm" role="group" aria-label={t('mfa.step')}>
        <div className="sec">
          <b>{t('mfa.step')}</b> {t(status.data?.radius === true ? 'mfa.stepHintRadius' : 'mfa.stepHint')}
        </div>
        {keys && (
          <div className="actions">
            <button
              type="button"
              className="btn pri"
              disabled={withKey.isPending}
              onClick={() => {
                withKey.mutate();
              }}
            >
              {withKey.isPending ? t('login.checking') : t('mfa.useKey')}
            </button>
            <span className="d">{t('mfa.orCode')}</span>
          </div>
        )}
        {keys && <KeyError error={withKey.error} />}
        {keys && status.data?.security_key_required === true && <p className="callout">{t('mfa.keyOnly')}</p>}
        <CodeForm
          label={t('mfa.code')}
          submit={t('mfa.verify')}
          recovery
          pending={verify.isPending}
          error={verify.error}
          onSubmit={(code) => {
            verify.mutate(code);
          }}
        />
        {cancel}
      </div>
    );
  }
  if (session.mfa_state === 'enroll_key') {
    return (
      <div className="frm" role="group" aria-label={t('mfa.keyStep')}>
        <div className="sec">
          <b>{t('mfa.keyStep')}</b>
        </div>
        {status.isSuccess && <FirstKey available={status.data.webauthn_available && webauthnSupported()} />}
        {status.isError && <KeyError error={status.error} />}
        {cancel}
      </div>
    );
  }
  return (
    <div className="frm" role="group" aria-label={t('mfa.enrolStep')}>
      <div className="sec">
        <b>{t('mfa.enrolStep')}</b>
      </div>
      <p className="callout">{t('mfa.enrolRequired')}</p>
      <TOTPSetup signingIn onCodes={onCodes} />
      {cancel}
    </div>
  );
}

/**
 * The organization's identity providers (ADR-0031): each button leaves for
 * the provider through the control plane, which brings the browser back
 * signed in, or to this page with an error code.
 */
function SingleSignOn({ returnTo }: { returnTo: string }) {
  const t = useT();
  const providers = useLoginProviders();
  const [params] = useSearchParams();
  const error = ssoError(params.get('sso_error'));
  const items = providers.data?.items ?? [];
  if (items.length === 0 && !error) return null;
  return (
    <div className="frm" role="group" aria-label={t('login.ssoTitle')}>
      {items.length > 0 && (
        <>
          <div className="sec">
            <b>{t('login.ssoTitle')}</b>
          </div>
          <div className="actions">
            {items.map((p) => (
              <a key={p.id} className="btn" href={startURL(p.id, returnTo)}>
                {t('login.sso', { name: p.name })} →
              </a>
            ))}
          </div>
        </>
      )}
      {error && (
        <p role="alert" className="callout bad">
          {t(`login.sso.${error}`)}
        </p>
      )}
      {items.length > 0 && <p className="d">— {t('login.or')} —</p>}
    </div>
  );
}

export function LoginPage({ lang, onLang }: { lang: Lang; onLang: (l: Lang) => void }) {
  const t = useT();
  const session = useSessionQuery();
  const login = useLogin();
  const navigate = useNavigate();
  const location = useLocation();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  // Recovery codes of an enrolment made while signing in: shown before
  // going on, though the session is complete by then.
  const [codes, setCodes] = useState<string[] | null>(null);
  const from = (location.state as { from?: string } | null)?.from ?? '/';
  const s = session.data;
  const brand = useBranding().data;
  const page = THEME_SURFACES[currentTheme()]?.bg ?? '#000000';
  const logo = logoFor(brand, luminance(page) >= 0.18);

  if (s && s.mfa_state === 'complete' && !codes) return <Navigate to={from} replace />;

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    login.mutate(
      { username, password },
      {
        onSuccess: () => {
          setPassword('');
        },
        onError: () => {
          setPassword('');
        },
      },
    );
  };

  return (
    <div className="app">
      <BrandBanner branding={brand} />
      <header className="status">
        <span>{(brand?.product_name ?? PRODUCT).toUpperCase()}</span>
        <span>{window.location.host}</span>
        <span className="r">
          <Clock />
        </span>
      </header>
      <main className="login">
        <div className="login-card">
          {logo || brand?.product_name ? (
            <div className="login-brand">
              {logo ? <img src={logo} alt={brand?.product_name ?? PRODUCT} /> : <span className="login-brand-name">{brand?.product_name}</span>}
            </div>
          ) : (
            <div className="logo" role="img" aria-label="BastionOS">
              {LOGO}
            </div>
          )}
          <p className="d">{t('login.subtitle')}</p>
          {codes && s ? (
            <div className="frm" role="group" aria-label={t('mfa.enrolStep')}>
              <div className="sec">
                <b>{t('mfa.enrolStep')}</b> {t('mfa.enrolled')}
              </div>
              <RecoveryCodes
                codes={codes}
                onDone={() => {
                  setCodes(null);
                  void navigate(from, { replace: true });
                }}
              />
            </div>
          ) : s ? (
            <SecondStep session={s} onCodes={setCodes} />
          ) : (
            <>
            <SingleSignOn returnTo={from} />
            <form className="frm" onSubmit={submit} aria-label={t('login.step')}>
              <div className="sec">
                <b>{t('login.step')}</b>
              </div>
              <label className="row2">
                <span className="d">{t('login.username')}</span>
                <input
                  className="in"
                  name="username"
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck={false}
                  required
                  autoFocus
                  value={username}
                  onChange={(e) => {
                    setUsername(e.target.value);
                  }}
                />
              </label>
              <label className="row2">
                <span className="d">{t('login.password')}</span>
                <input
                  className="in"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => {
                    setPassword(e.target.value);
                  }}
                />
              </label>
              {login.isError && (
                <p role="alert" className="callout bad">
                  {t(errorKey(login.error), { n: minutesLeft(login.error) })}
                </p>
              )}
              <div className="actions">
                <button className="btn pri" type="submit" disabled={login.isPending}>
                  {login.isPending ? t('login.checking') : t('login.submit')} ↵
                </button>
              </div>
            </form>
            </>
          )}
          <div className="actions">
            <span className="d">lang</span>
            {LANGS.map((l) => (
              <button
                key={l}
                type="button"
                className={l === lang ? 'hi b' : 'd'}
                aria-pressed={l === lang}
                onClick={() => {
                  onLang(l);
                }}
              >
                {l}
              </button>
            ))}
            <span className="f r">community</span>
          </div>
          <p className="motd">{brand?.login_message ?? t('login.motd')}</p>
          {brand?.customized && <p className="motd powered">{t('brand.poweredBy')}</p>}
        </div>
      </main>
    </div>
  );
}
