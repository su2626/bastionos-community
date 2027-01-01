// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { lazy, Suspense, useRef, useState, type ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import type { DesktopState } from '../components/RemoteDesktop';
import { CopyButton, ErrorLine, Loading } from '../components/ui';
import { CTRL_ALT_DEL, desktopName, isDesktopProtocol, useDesktopTargets, type DesktopAsset, type DesktopProtocol } from '../lib/desktop';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import { notMember, terminalLink } from '../lib/targets';
import { refusalKey } from '../lib/terminal';

// Guacamole's client is loaded with the first desktop, not with the console.
const RemoteDesktop = lazy(() => import('../components/RemoteDesktop').then((m) => ({ default: m.RemoteDesktop })));

/** The desktops the user may open, each account with a button that opens it in a tab of its own. */
function Targets({ assets, truncated }: { assets: DesktopAsset[]; truncated: boolean }) {
  const t = useT();
  const [q, setQ] = useState('');
  const needle = q.trim().toLowerCase();
  const rows = assets
    .flatMap((asset) => asset.accounts.filter((c) => c.actions.includes('connect')).map((account) => ({ asset, account })))
    .filter(({ asset, account }) => !needle || asset.name.toLowerCase().includes(needle) || asset.address.toLowerCase().includes(needle) || account.username.toLowerCase().includes(needle))
    .sort((a, b) => a.asset.name.localeCompare(b.asset.name) || a.asset.protocol.localeCompare(b.asset.protocol) || a.account.username.localeCompare(b.account.username));
  return (
    <>
      <div className="pad db-tools">
        <input className="box" value={q} onChange={(e) => { setQ(e.target.value); }} placeholder={t('desk.filter')} aria-label={t('desk.filterLabel')} maxLength={200} />
      </div>
      {assets.length === 0 ? (
        <p className="d pad">{t('desk.none')}</p>
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('trm.asset')}</th>
                <th>{t('assets.address')}</th>
                <th>{t('db.protocol')}</th>
                <th className="num">{t('db.port')}</th>
                <th>{t('db.account')}</th>
                <th aria-label={t('acc.actions')} />
              </tr>
            </thead>
            <tbody>
              {rows.map(({ asset, account }) => (
                <tr key={`${asset.protocol}-${account.id}`}>
                  <td className="b">{asset.name}</td>
                  <td className="d">{asset.address}</td>
                  <td className="d">{desktopName(asset.protocol)}</td>
                  <td className="d num">{asset.ssh_port}</td>
                  <td>{account.username}</td>
                  <td className="num">
                    <a
                      className="btn pri"
                      href={terminalLink(asset.name, account.username, asset.protocol)}
                      target="_blank"
                      rel="noopener"
                      aria-label={t('desk.openFor', { account: account.username, asset: asset.name })}
                    >
                      {t('desk.open')}
                    </a>
                  </td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr>
                  <td className="empty" colSpan={6}>
                    {t('assets.noMatch')}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
      {truncated && <p className="f pad">{t('trm.truncated')}</p>}
    </>
  );
}

/** Remote desktops (ADR-0067): the RDP and VNC accounts the user may open in the browser. */
export function DesktopsPage() {
  const t = useT();
  const { org } = useSession();
  const targets = useDesktopTargets(org?.id ?? '');
  return (
    <div className="db">
      <div className="head">
        <h1>{t('desk.title')}</h1>
        <span className="d">{t('desk.hint')}</span>
      </div>
      {!org ? (
        <p className="d pad">{t('home.noOrg')}</p>
      ) : targets.isError ? (
        <div className="pad">{notMember(targets.error) ? <p className="d">{t('acc.notMember')}</p> : <ErrorLine error={targets.error} />}</div>
      ) : targets.data === undefined ? (
        <Loading />
      ) : (
        <Targets key={org.id} assets={targets.data.assets} truncated={targets.data.truncated} />
      )}
    </div>
  );
}

const ENDS: Record<string, Key> = {
  client_disconnected: 'desk.end.left',
  terminated: 'desk.end.terminated',
  expired: 'desk.end.expired',
  gateway_shutdown: 'desk.end.shutdown',
  target_closed: 'desk.end.closed',
  recording_failed: 'term.err.recording',
};

/**
 * Why the desktop did not open. When Windows refuses the account before its
 * desktop, guacd can only guess ("wrong security type?"): what to check is
 * said instead.
 */
function desktopRefusal(t: ReturnType<typeof useT>, mode: DesktopProtocol, s: Extract<DesktopState, { kind: 'refused' }>) {
  const message = s.message ?? '';
  switch (s.code) {
    case 'DESKTOP_SIGN_IN':
      return t(mode === 'rdp' ? 'desk.err.nego' : 'desk.err.signIn');
    case 'DESKTOP_DENIED':
      return t('desk.err.denied');
    case 'DESKTOP_ERROR':
      return mode === 'rdp' && /security (negotiation|type)/i.test(message) ? t('desk.err.nego') : t('desk.err.desktop', { message });
    default:
      return t(refusalKey(s.code));
  }
}

/** One desktop, filling the tab: its state, its tools, and the desktop. */
export function DesktopViewPage() {
  const t = useT();
  const { org } = useSession();
  const [params] = useSearchParams();
  const mode = params.get('mode');
  const asset = params.get('asset') ?? '';
  const account = params.get('account') ?? '';
  if (!org || !isDesktopProtocol(mode) || !asset || !account) {
    return (
      <div className="pad">
        <p className="d">{t('desk.badLink')}</p>
        <Link to="/desktops">{t('desk.title')}</Link>
      </div>
    );
  }
  return <DesktopView org={org.id} mode={mode} asset={asset} account={account} />;
}

/**
 * A desktop with its tools: in a browser tab of its own, or in a tab of
 * the terminal space, which follows its state (onState) and adds its own
 * buttons at the end of the bar (extra).
 */
export function DesktopView({
  org,
  mode,
  asset,
  account,
  onState,
  extra,
  focusOnReady = true,
}: {
  org: string;
  mode: DesktopProtocol;
  asset: string;
  account: string;
  onState?: (s: DesktopState) => void;
  extra?: ReactNode;
  /** Whether the desktop takes the keys once connected (default true). */
  focusOnReady?: boolean;
}) {
  const t = useT();
  const [state, setState] = useState<DesktopState>({ kind: 'connecting' });
  const [attempt, setAttempt] = useState(0);
  const [copied, setCopied] = useState('');
  const [paste, setPaste] = useState('');
  const [tools, setTools] = useState(false);
  const clipboardRef = useRef<((text: string) => void) | null>(null);
  const keysRef = useRef<((keysyms: number[]) => void) | null>(null);
  const frameRef = useRef<HTMLDivElement>(null);
  const follow = (s: DesktopState) => {
    setState(s);
    onState?.(s);
  };
  const open = state.kind === 'open';
  const actions = open ? state.actions : [];
  return (
    <div className="desk" ref={frameRef}>
      <div className="desk-bar" role="toolbar" aria-label={t('desk.tools')}>
        <b>{`${account}@${asset}`}</b>
        <span className="f">{desktopName(mode)}</span>
        <span className="d" role="status">
          {state.kind === 'connecting'
            ? t('desk.connecting')
            : state.kind === 'open'
              ? state.recorded
                ? t('trm.recorded')
                : t('trm.notRecorded')
              : state.kind === 'ended'
                ? t(ENDS[state.reason] ?? 'desk.end.closed')
                : desktopRefusal(t, mode, state)}
        </span>
        <span className="r" />
        {open && (
          <>
            {mode !== 'web' && (
              <button type="button" className="btn" onClick={() => { keysRef.current?.(CTRL_ALT_DEL); }}>
                {t('desk.ctrlAltDel')}
              </button>
            )}
            {(actions.includes('upload') || actions.includes('download')) && (
              <button type="button" className="btn" aria-expanded={tools} onClick={() => { setTools(!tools); }}>
                {t('desk.clipboard')}
              </button>
            )}
            <button
              type="button"
              className="btn"
              onClick={() => {
                void frameRef.current?.requestFullscreen().catch(() => undefined);
              }}
            >
              {t('desk.fullscreen')}
            </button>
          </>
        )}
        {(state.kind === 'ended' || state.kind === 'refused') && (
          <button type="button" className="btn pri" onClick={() => { setAttempt(attempt + 1); }}>
            {t('desk.reconnect')}
          </button>
        )}
        {extra}
      </div>
      {tools && open && (
        <div className="desk-clip pad">
          {actions.includes('upload') && (
            <div>
              <label>
                <span className="d">{t('desk.toDesktop')}</span>
                <textarea className="box" rows={3} maxLength={65536} value={paste} onChange={(e) => { setPaste(e.target.value); }} />
              </label>
              <button
                type="button"
                className="btn"
                disabled={paste === ''}
                onClick={() => {
                  clipboardRef.current?.(paste);
                }}
              >
                {t('desk.send')}
              </button>
            </div>
          )}
          {actions.includes('download') && (
            <div>
              <span className="d">{t('desk.fromDesktop')}</span>
              <textarea className="box" rows={3} readOnly value={copied} aria-label={t('desk.fromDesktop')} />
              {copied !== '' && <CopyButton text={copied} label={t('desk.copy')} />}
            </div>
          )}
        </div>
      )}
      <Suspense fallback={<Loading />}>
        <RemoteDesktop
          org={org}
          mode={mode}
          account={account}
          asset={asset}
          attempt={attempt}
          onState={follow}
          onClipboard={setCopied}
          clipboardRef={clipboardRef}
          keysRef={keysRef}
          focusOnReady={focusOnReady}
        />
      </Suspense>
    </div>
  );
}
