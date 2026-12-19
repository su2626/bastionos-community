// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useId, useRef, useState, type DragEvent, type KeyboardEvent, type PointerEvent, type ReactNode, type SyntheticEvent } from 'react';
import { useSearchParams } from 'react-router';
import { AssetIcon } from '../components/AssetIcon';
import { NoAccessList } from '../components/NoAccess';
import type { DesktopState } from '../components/RemoteDesktop';
import { FileBrowser } from '../components/FileBrowser';
import { SharePanel } from '../components/SharePanel';
import { ErrorLine, Loading } from '../components/ui';
import { WebTerminal, type TermState, type Typed } from '../components/WebTerminal';
import { Info } from '../components/Info';
import { castSplit, groupOf, MAX_TARGETS, roleOf, start, toggle, without, type Cast } from '../lib/broadcast';
import { kindName } from '../lib/access';
import { ORACLE_SERVICE, protocolName, useNewDatabaseToken } from '../lib/databases';
import { useRdpFile } from '../lib/desktop';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { credentialKey } from '../lib/secrets';
import { useSession, useUpdatePreferences } from '../lib/session';
import {
  accountsFor,
  allows,
  clientCommand,
  defaultAccount,
  fromAccess,
  hasNative,
  modesOf,
  notMember,
  protocolOf,
  treeRows,
  useAllAccess,
  useMyTargets,
  type Mode,
  type MyTargetAccount,
  type MyTargetAsset,
  type MyTargets,
} from '../lib/targets';
import type { SessionState } from '../lib/useWorkbench';
import { TERMINAL_THEMES, type TerminalTheme, type TerminalThemeInfo } from '../lib/themes';
import { closed, EQUAL, focused, LAYOUTS, neighbour, place, put, relayout, share, show, single, SLOTS, splitKey, tracks, type Layout, type Sizes, type Split } from '../lib/split';
import { stateLine } from '../lib/termstate';
import { useAutoConnect, useFavorites, useRecent, useSavedSplit } from '../lib/workspace';
import { TargetForm } from './Connect';
import { Issued } from './Databases';
import { DesktopView } from './Desktops';
import { Workbench } from './Workbench';

/**
 * One open session: an asset, a mode and an account. Several sessions may
 * open the same target (two shells side by side): each is a session of its
 * own, numbered from the second one.
 */
interface Tab {
  key: string;
  /** 1 for the first session on this target among those open, then 2, 3… */
  n: number;
  assetId: string;
  asset: string;
  /** The asset's platform, for its icon. */
  platform: string;
  account: string;
  mode: Mode;
  /** The database's protocol, for the workbench (sql). */
  protocol?: string;
  /** The workbench's view to open with (sql). */
  view?: 'cli' | 'gui';
  attempt: number;
  state: TermState;
}

/** What each mode is called: in the connection window, and after the name in a tab. */
const MODE_NAME: Record<Mode | 'native', Key> = {
  ssh: 'trm.modeSSH',
  sftp: 'trm.modeSFTP',
  telnet: 'trm.modeTelnet',
  rdp: 'trm.modeRDP',
  vnc: 'trm.modeVNC',
  web: 'trm.modeWeb',
  sql: 'trm.modeSQL',
  native: 'trm.modeNative',
};
/** What a direct button of the asset's card says. */
const MODE_AS: Record<Mode, Key> = {
  ssh: 'trm.sshAs',
  sftp: 'trm.filesAs',
  telnet: 'trm.telnetAs',
  rdp: 'trm.rdpAs',
  vnc: 'trm.vncAs',
  web: 'trm.webAs',
  sql: 'trm.sqlAs',
};
/** The short word after the name in a tab; none for a shell. */
const MODE_TAG: Record<Mode, string> = { ssh: '', sftp: 'SFTP', telnet: 'Telnet', rdp: 'RDP', vnc: 'VNC', web: 'Web', sql: 'SQL' };
/** A tab that holds a whole tool of its own (a desktop, the workbench), with its own bar. */
const isApp = (m: Mode) => m === 'rdp' || m === 'vnc' || m === 'web' || m === 'sql';
/** A shell in a web terminal: what a broadcast reaches (ADR-0148). */
const isShell = (m: Mode) => m === 'ssh' || m === 'telnet';

/**
 * Every way the window and the card offer to open asset, in a fixed order:
 * SSH's shell and files together (one may need an account the other has
 * not), and a native client's token for a database or a cluster the
 * workbench does not open.
 */
function shownModes(asset: MyTargetAsset): (Mode | 'native')[] {
  const shown: (Mode | 'native')[] = modesOf(asset);
  if (asset.accounts.length > 0) for (const m of ['ssh', 'sftp'] as const) if (!shown.includes(m)) shown.push(m);
  if (!shown.includes('sql') && hasNative(asset)) shown.push('native');
  const order: (Mode | 'native')[] = ['ssh', 'sftp', 'telnet', 'rdp', 'vnc', 'web', 'sql', 'native'];
  return shown.sort((a, b) => order.indexOf(a) - order.indexOf(b));
}

/** A protocol as people write it. */
function protocolLabel(p: string): string {
  return p === 'telnet' ? 'Telnet' : p === 'web' ? 'Web' : p === 'ssh' || p === 'rdp' || p === 'vnc' ? p.toUpperCase() : protocolName(p);
}

/** A desktop's state, as a tab follows it. */
function fromDesktop(s: DesktopState): TermState {
  switch (s.kind) {
    case 'open':
      return { kind: 'open', target: s.target, connection: s.connection, recorded: s.recorded, since: s.since };
    case 'ended':
      return { kind: 'ended', reason: s.reason };
    case 'refused':
      return { kind: 'refused', code: s.code };
  }
  return { kind: 'connecting' };
}

/** The workbench's state, as a tab follows it. */
function fromWorkbench(s: SessionState, target: string): TermState {
  switch (s.kind) {
    case 'open':
      return { kind: 'open', target, since: Date.now() };
    case 'closed':
      return { kind: 'ended', reason: s.reason };
    case 'refused':
      return { kind: 'refused', code: s.code };
  }
  return { kind: 'connecting' };
}

/** The icon of a tab's asset, and its state as a dot. */
function TabMark({ tab }: { tab: Pick<Tab, 'platform' | 'state'> }) {
  return (
    <>
      <span className={`dot ${tab.state.kind === 'open' ? 'go' : tab.state.kind === 'connecting' ? 'd' : 'bad'}`} aria-hidden="true">
        ●
      </span>
      <AssetIcon platform={tab.platform} size={14} />
    </>
  );
}

let opened = 0;
const tabKey = (asset: string, mode: Mode, account: string) => `${mode}:${account}@${asset}#${String(++opened)}`;
const sameTarget = (x: Pick<Tab, 'asset' | 'account' | 'mode'>, y: Pick<Tab, 'asset' | 'account' | 'mode'>) =>
  x.asset === y.asset && x.account === y.account && x.mode === y.mode;
/** account@asset, with its number when the target has several sessions. */
const tabName = (x: Pick<Tab, 'asset' | 'account' | 'n'>) => `${x.account}@${x.asset}${x.n > 1 ? ` (${String(x.n)})` : ''}`;

/** A duration since a time, as h:mm:ss, ticking every second. */
function Elapsed({ since }: { since: number }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => { setNow(Date.now()); }, 1000);
    return () => { clearInterval(id); };
  }, []);
  const s = Math.max(0, Math.floor((now - since) / 1000));
  const pad = (n: number) => String(n).padStart(2, '0');
  return <>{`${String(Math.floor(s / 3600))}:${pad(Math.floor(s / 60) % 60)}:${pad(s % 60)}`}</>;
}

/**
 * The window that picks the mode, the account and the way to connect
 * before opening, and can remember the choice for the next double click.
 */
function ConnectDialog({
  org: orgId,
  asset,
  user,
  gateway,
  remembered,
  onOpen,
  onRemember,
  onClose,
}: {
  org: string;
  asset: MyTargetAsset;
  user: string;
  gateway: MyTargets['ssh_gateway'];
  remembered: { mode: Mode; account: string } | undefined;
  onOpen: (mode: Mode, account: MyTargetAccount) => void;
  onRemember: (choice: { mode: Mode; account: string } | null) => void;
  onClose: () => void;
}) {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = useSession();
  const issue = useNewDatabaseToken(orgId);
  const rdp = useRdpFile(orgId);
  const shown = shownModes(asset);
  const [mode, setMode] = useState<Mode | 'native'>(remembered && shown.includes(remembered.mode) ? remembered.mode : (shown[0] ?? 'ssh'));
  // A database's token is the native client's way into a workbench's base too.
  const native = mode === 'native' || (mode === 'sql' && hasNative(asset));
  const builtin = mode !== 'native';
  const app = mode === 'ssh' || mode === 'sftp' || mode === 'telnet' || mode === 'rdp' || native;
  const [method, setMethod] = useState<'builtin' | 'app'>(builtin ? 'builtin' : 'app');
  const how = !builtin ? 'app' : !app ? 'builtin' : method;
  const usable = accountsFor(asset, mode).filter((c) => allows(c, mode));
  const [chosen, setChosen] = useState(() => (usable.some((c) => c.id === remembered?.account) ? (remembered?.account ?? '') : (usable[0]?.id ?? '')));
  const [auto, setAuto] = useState(remembered !== undefined);
  const [service, setService] = useState('');
  const account = usable.find((c) => c.id === chosen) ?? usable[0];
  const protocol = protocolOf(asset, mode === 'sql' ? 'native' : mode);
  const firstRef = useRef<HTMLButtonElement>(null);
  const before = useRef<Element | null>(null);
  useEffect(() => {
    before.current = document.activeElement;
    firstRef.current?.focus();
    return () => {
      if (before.current instanceof HTMLElement) before.current.focus();
    };
  }, []);
  const pick = (m: Mode | 'native') => {
    setMode(m);
    issue.reset();
    rdp.reset();
  };
  const canOpen = account !== undefined && how === 'builtin' && mode !== 'native';
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!canOpen) return;
    onRemember(auto ? { mode, account: account.id } : null);
    onOpen(mode, account);
  };
  const title = `dlg-${asset.id}`;
  // An SSH client reaches a Telnet target only when it offers no SSH.
  const command =
    account && org && (mode === 'ssh' || mode === 'sftp' || (mode === 'telnet' && asset.noSsh))
      ? clientCommand({ user, account: account.username, asset: asset.name, org: org.slug }, gateway, window.location.hostname, mode)
      : '';
  const oracle = protocol === 'oracle';
  const builtinText: Key =
    mode === 'sftp' ? 'trm.builtinFiles' : mode === 'telnet' ? 'trm.builtinTelnet' : mode === 'rdp' || mode === 'vnc' ? 'trm.builtinDesktop' : mode === 'web' ? 'trm.builtinWeb' : mode === 'sql' ? 'trm.builtinSQL' : 'trm.builtinTerminal';
  return (
    <div className="overlay" onClick={onClose}>
      <form
        className={`dialog${issue.data ? ' wide' : ''}`}
        role="dialog"
        aria-modal="true"
        aria-labelledby={title}
        onSubmit={submit}
        onClick={(e) => { e.stopPropagation(); }}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.stopPropagation();
            onClose();
          }
        }}
      >
        <div className="dialog-head">
          <AssetIcon platform={asset.platform} label={kindName(asset.platform, t)} size={16} />
          <b id={title}>{t('trm.connectTo', { asset: asset.name })}</b>
          <span className="d">{asset.address}</span>
          <button type="button" className="x r" aria-label={t('common.close')} onClick={onClose}>
            ×
          </button>
        </div>
        {shown.length === 0 ? (
          <p className="d">{t('trm.noAccountForMode')}</p>
        ) : (
          <div className="seg-tabs" role="tablist" aria-label={t('trm.mode')}>
            {shown.map((m, i) => (
              <button key={m} ref={i === 0 ? firstRef : undefined} type="button" role="tab" className="seg" aria-selected={mode === m} onClick={() => { pick(m); }}>
                {m === 'native' && protocol ? `${protocolLabel(protocol)} · ${t('trm.modeNative')}` : t(MODE_NAME[m])}
              </button>
            ))}
          </div>
        )}
        <label className="field">
          <span className="d">{t('trm.account')}</span>
          {usable.length === 0 ? (
            <span className="d">{t('trm.noAccountForMode')}</span>
          ) : (
            <select value={account?.id ?? ''} onChange={(e) => { setChosen(e.target.value); issue.reset(); }}>
              {usable.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.username}
                  {c.privileged ? ` · ${t('accounts.privilegedShort')}` : ''}
                  {` · ${t(credentialKey(c.credential_type))}`}
                </option>
              ))}
            </select>
          )}
        </label>
        <fieldset className="field">
          <legend className="d">{t('trm.method')}</legend>
          <div className="seg-tabs">
            <button type="button" className="seg" aria-pressed={how === 'builtin'} disabled={!builtin} onClick={() => { setMethod('builtin'); }}>
              {t('trm.builtin')}
            </button>
            <button type="button" className="seg" aria-pressed={how === 'app'} disabled={!app} onClick={() => { setMethod('app'); }}>
              {t('trm.app')}
            </button>
          </div>
          <div className="method-body">
            {how === 'builtin' ? (
              <span className="d">{t(builtinText)}</span>
            ) : command ? (
              <>
                <span className="d">{t(mode === 'sftp' ? 'trm.clientSftp' : 'trm.client')}</span> <code className="wrap-any">{command}</code>
              </>
            ) : mode === 'telnet' ? (
              <span className="d">{t('trm.telnetNoClient')}</span>
            ) : mode === 'rdp' ? (
              rdp.data ? (
                <span className="go" role="status">{t('work.rdpFile.ready', { file: rdp.data.file, time: fmt.time(rdp.data.expiresAt) })}</span>
              ) : (
                <span className="d">{t('trm.appRdp')}</span>
              )
            ) : (
              <>
                <span className="d">{t('trm.appToken')}</span>
                {oracle && !issue.data && (
                  <label className="field">
                    <span className="d">{t('db.oracleDatabaseService')}</span>
                    <input className="box" value={service} maxLength={128} placeholder="FREEPDB1" onChange={(e) => { setService(e.target.value); }} />
                  </label>
                )}
              </>
            )}
            {(issue.isError || rdp.isError) && <ErrorLine error={issue.error ?? rdp.error} />}
          </div>
        </fieldset>
        {issue.data && (
          <div className="dlg-issued">
            <Issued token={issue.data} onClose={() => { issue.reset(); }} />
          </div>
        )}
        {how === 'builtin' && (
          <label className="check" title={t('trm.autoHint')}>
            <input type="checkbox" checked={auto} onChange={(e) => { setAuto(e.target.checked); }} />
            {t('trm.auto')}
          </label>
        )}
        <div className="actions">
          {how === 'builtin' ? (
            <button className="btn pri" type="submit" disabled={!canOpen}>
              {t('trm.open')} ↵
            </button>
          ) : command ? (
            <button
              className="btn pri"
              type="button"
              disabled={!account}
              onClick={() => {
                // The clipboard needs a secure page; the command stays shown above.
                if ('clipboard' in navigator) void navigator.clipboard.writeText(command).catch(() => undefined);
              }}
            >
              {t('trm.copy')}
            </button>
          ) : mode === 'rdp' ? (
            <button
              className="btn pri"
              type="button"
              disabled={!account || rdp.isPending}
              onClick={() => { if (account) rdp.mutate({ asset: asset.name, account: account.username, mode: 'rdp' }); }}
            >
              {t('trm.getRdpFile')}
            </button>
          ) : (
            native && !issue.data && (
              <button
                className="btn pri"
                type="button"
                disabled={!account || issue.isPending || (oracle && !ORACLE_SERVICE.test(service.trim()))}
                onClick={() => {
                  if (!account) return;
                  issue.mutate({ asset: asset.name, account: account.username, ttl_minutes: 480, ...(oracle ? { oracle_service: service.trim() } : {}) });
                }}
              >
                {t('db.issue')}
              </button>
            )
          )}
          <button className="btn" type="button" onClick={onClose}>
            {t('common.cancel')} <kbd>{t('trm.esc')}</kbd>
          </button>
        </div>
        <p className="f">{t('trm.autoHint')}</p>
      </form>
    </div>
  );
}

/** The tree of what the user may open, with a filter and keyboard moves. */
function TargetTree({
  data,
  selected,
  favs,
  onSelect,
  onOpen,
  onChoose,
  onFav,
}: {
  data: MyTargets;
  selected: string;
  favs: readonly string[];
  onSelect: (asset: MyTargetAsset) => void;
  onOpen: (asset: MyTargetAsset) => void;
  onChoose: (asset: MyTargetAsset) => void;
  onFav: (asset: MyTargetAsset) => void;
}) {
  const t = useT();
  const [filter, setFilter] = useState('');
  const [closed, setClosed] = useState<ReadonlySet<string>>(new Set());
  const [cursor, setCursor] = useState('');
  const rows = treeRows(data, filter, closed);
  const at = Math.max(
    rows.findIndex((r) => r.id === (cursor || selected)),
    0,
  );
  const current = rows[at];
  const toggle = (id: string, open?: boolean) => {
    const next = new Set(closed);
    if (open ?? next.has(id)) next.delete(id);
    else next.add(id);
    setClosed(next);
  };
  const onKey = (e: KeyboardEvent) => {
    const move = (i: number) => {
      const r = rows[Math.min(Math.max(i, 0), rows.length - 1)];
      if (!r) return;
      setCursor(r.id);
      if (r.kind === 'asset') onSelect(r.asset);
    };
    switch (e.key) {
      case 'ArrowDown':
        move(at + 1);
        break;
      case 'ArrowUp':
        move(at - 1);
        break;
      case 'ArrowRight':
        if (current?.kind === 'node' && !current.open) toggle(current.id, true);
        else move(at + 1);
        break;
      case 'ArrowLeft':
        if (current?.kind === 'node' && current.open) toggle(current.id, false);
        else {
          // To the node above.
          const depth = current?.depth ?? 0;
          for (let i = at - 1; i >= 0; i--) {
            const r = rows[i];
            if (r?.kind === 'node' && r.depth < depth) {
              move(i);
              break;
            }
          }
        }
        break;
      case 'Enter':
        if (current?.kind === 'asset') onChoose(current.asset);
        else if (current) toggle(current.id);
        break;
      default:
        return;
    }
    e.preventDefault();
  };
  return (
    <div className="ws-tree">
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input
          value={filter}
          onChange={(e) => { setFilter(e.target.value); }}
          placeholder={t('trm.filter')}
          aria-label={t('trm.filterLabel')}
          maxLength={200}
        />
      </div>
      {data.assets.length === 0 ? (
        <p className="d pad">{t('trm.none')}</p>
      ) : rows.length === 0 ? (
        <p className="d pad">{t('assets.noMatch')}</p>
      ) : (
        <ul
          className="tree"
          role="tree"
          aria-label={t('trm.tree')}
          tabIndex={0}
          aria-activedescendant={current ? `tr-${current.id}` : undefined}
          onKeyDown={onKey}
        >
          {rows.map((r) =>
            r.kind === 'node' ? (
              <li
                key={r.id}
                id={`tr-${r.id}`}
                role="treeitem"
                aria-level={r.depth + 1}
                aria-expanded={r.open}
                aria-selected={false}
                className={`tree-node${current?.id === r.id ? ' at' : ''}`}
                style={{ paddingLeft: `${String(r.depth * 14 + 6)}px` }}
                onClick={() => {
                  setCursor(r.id);
                  if (!filter) toggle(r.id);
                }}
              >
                <span className="f" aria-hidden="true">
                  {r.open ? '▾' : '▸'}
                </span>{' '}
                <span>{r.name}/</span> <span className="f">{r.count}</span>
              </li>
            ) : (
              <li
                key={r.id}
                id={`tr-${r.id}`}
                role="treeitem"
                aria-level={r.depth + 1}
                aria-selected={r.id === selected}
                className={`tree-asset${r.id === selected ? ' sel' : ''}${current?.id === r.id ? ' at' : ''}`}
                style={{ paddingLeft: `${String(r.depth * 14 + 20)}px` }}
                onClick={() => {
                  setCursor(r.id);
                  onSelect(r.asset);
                }}
                onDoubleClick={() => { onOpen(r.asset); }}
                onContextMenu={(e) => {
                  e.preventDefault();
                  setCursor(r.id);
                  onChoose(r.asset);
                }}
              >
                <AssetIcon platform={r.asset.platform} label={kindName(r.asset.platform, t)} size={15} />
                <span className="b">{r.asset.name}</span> <span className="d">{r.asset.address}</span>
                <button
                  type="button"
                  className={`star${favs.includes(r.id) ? ' on' : ''}`}
                  tabIndex={-1}
                  aria-label={t(favs.includes(r.id) ? 'trm.unfav' : 'trm.fav', { asset: r.asset.name })}
                  onClick={(e) => {
                    e.stopPropagation();
                    onFav(r.asset);
                  }}
                  onDoubleClick={(e) => { e.stopPropagation(); }}
                >
                  {favs.includes(r.id) ? '★' : '☆'}
                </button>
              </li>
            ),
          )}
        </ul>
      )}
      {data.truncated && <p className="f pad">{t('trm.truncated')}</p>}
    </div>
  );
}

/** A titled part of a side pane that folds. */
function Section({ title, count, children, grow, folded }: { title: string; count?: number; children: ReactNode; grow?: boolean; folded?: boolean }) {
  const [open, setOpen] = useState(!folded);
  return (
    <section className={`ws-sec${grow && open ? ' grow' : ''}`} aria-label={title}>
      <button type="button" className="ws-sec-head" aria-expanded={open} onClick={() => { setOpen(!open); }}>
        <span className="f" aria-hidden="true">
          {open ? '▾' : '▸'}
        </span>{' '}
        {title}
        {count !== undefined && <span className="f r">{count}</span>}
      </button>
      {open && children}
    </section>
  );
}

/**
 * The terminal theme, chosen next to the session: the same preference as
 * in the settings, saved for the user and applied at once to every tab.
 */
function ThemePick() {
  const t = useT();
  const { session } = useSession();
  const update = useUpdatePreferences();
  const current = TERMINAL_THEMES.find((th) => th.id === session.preferences.terminal_theme) ?? TERMINAL_THEMES[0];
  return (
    <>
      <div className="ws-pane-head">
        <label htmlFor="trm-theme">{t('settings.terminalTheme')}</label>
      </div>
      <div className="ws-info ws-theme">
        <select
          id="trm-theme"
          className="box"
          value={current?.id}
          onChange={(e) => { update.mutate({ terminal_theme: e.target.value as TerminalTheme }); }}
        >
          {TERMINAL_THEMES.map((th) => (
            <option key={th.id} value={th.id}>
              {t(`term.${th.id}`)}
            </option>
          ))}
        </select>
        {current && (
          <span className="swatches" aria-hidden="true" style={{ background: current.bg }}>
            {current.ansi.map((c, i) => (
              // The 16 ANSI colours, in their fixed order.
              <span key={i} style={{ background: c }} />
            ))}
          </span>
        )}
        {update.isError && <ErrorLine error={update.error} />}
      </div>
      <div className="ws-info">
        <label className="check" title={t('settings.suggestHint')}>
          <input
            type="checkbox"
            checked={session.preferences.terminal_suggestions}
            onChange={(e) => { update.mutate({ terminal_suggestions: e.target.checked }); }}
          />
          {t('settings.suggest')}
        </label>
      </div>
    </>
  );
}

/** Open sessions, each brought back with one click. */
function OpenSessions({ title, tabs, verb, onPick }: { title: string; tabs: readonly Tab[]; verb: 'trm.showHere' | 'trm.bringBack'; onPick: (key: string) => void }) {
  const t = useT();
  if (tabs.length === 0) return null;
  return (
    <div className="ws-open" role="group" aria-label={title}>
      <p className="f">{title}</p>
      <ul className="ws-list">
        {tabs.map((x) => (
          <li key={x.key}>
            <button type="button" className="ws-open-row" onClick={() => { onPick(x.key); }}>
              <TabMark tab={x} /> {t(verb, { target: tabName(x) })}
              {MODE_TAG[x.mode] && <span className="f"> {MODE_TAG[x.mode]}</span>}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** The right pane: the active session, or the asset selected in the tree. */
function SessionPanel({
  tab,
  asset,
  sessions,
  onDirect,
  onChoose,
  onShow,
}: {
  tab: Tab | undefined;
  asset: MyTargetAsset | undefined;
  /** The sessions open on the asset, to come back to. */
  sessions: readonly Tab[];
  onDirect: (asset: MyTargetAsset, mode: Mode, account: MyTargetAccount) => void;
  onChoose: (asset: MyTargetAsset) => void;
  onShow: (key: string) => void;
}) {
  const t = useT();
  const { org } = useSession();
  if (tab) {
    const s = tab.state;
    return (
      <>
        <div className="ws-pane-head">{t('trm.session')}</div>
        <div className="ws-info">
          <div className="ws-title">
            <TabMark tab={tab} />{' '}
            <b>
              {tabName(tab)}
            </b>
          </div>
          <div className="kv">
            <span>{t('trm.asset')}</span>
            <span>{asset?.name ?? tab.asset}</span>
            {asset && (
              <>
                <span>{t('assets.address')}</span>
                <span>{asset.address}</span>
              </>
            )}
            <span>{t('trm.account')}</span>
            <span>{tab.account}</span>
            <span>{t('trm.protocol')}</span>
            <span>{tab.mode === 'sql' && tab.protocol ? `${protocolName(tab.protocol)} · ${t('trm.modeSQL')}` : tab.mode.toUpperCase()}</span>
            <span>{t('trm.state')}</span>
            <span>{s.kind === 'open' ? t('trm.connected') : s.kind === 'connecting' ? t('trm.connecting') : t('trm.ended')}</span>
            {s.kind === 'open' && (
              <>
                <span>{t('trm.duration')}</span>
                <span>
                  <Elapsed since={s.since} />
                </span>
                <span>{t('trm.sessionId')}</span>
                <span className="wrap-any">{s.connection ?? '—'}</span>
                <span>{t('trm.recording')}</span>
                <span>
                  {tab.mode === 'sftp' ? t('trm.filesAudit') : tab.mode === 'sql' ? t('trm.sqlAudit') : s.recorded === undefined ? '—' : s.recorded ? t('trm.recorded') : t('trm.notRecorded')}
                </span>
              </>
            )}
          </div>
        </div>
        <div className="ws-pane-head">{t('trm.monitoring')}</div>
        <p className="f ws-info">{t('trm.monitoringSoon')}</p>
        {(tab.mode === 'ssh' || tab.mode === 'telnet') && <ThemePick />}
        <div className="ws-pane-head">{t('trm.sharing')}</div>
        {s.kind === 'open' && s.connection && (tab.mode === 'ssh' || tab.mode === 'telnet') && org ? (
          <div className="ws-info">
            <SharePanel org={org.id} connection={s.connection} />
          </div>
        ) : (
          <p className="f ws-info">{t('trm.sharingIdle')}</p>
        )}
      </>
    );
  }
  if (!asset) {
    return (
      <>
        <div className="ws-pane-head">{t('trm.assetPane')}</div>
        <p className="d ws-info">{t('trm.noSession')}</p>
      </>
    );
  }
  const modes = shownModes(asset).filter((m): m is Mode => m !== 'native');
  const names = [...new Set([...asset.accounts, ...(asset.telnet ?? []), ...(asset.access ?? []).flatMap((p) => p.accounts)].map((c) => c.username))].sort();
  const ports = (asset.access ?? []).map((p) => `${protocolLabel(p.protocol)} ${String(p.port)}`);
  return (
    <section aria-label={t('trm.card', { asset: asset.name })}>
      <div className="ws-pane-head">{t('trm.assetPane')}</div>
      <div className="ws-info">
        <div className="ws-title">
          <AssetIcon platform={asset.platform} size={16} /> <b>{asset.name}</b>
        </div>
        <div className="kv">
          <span>{t('assets.address')}</span>
          <span>{asset.address}</span>
          <span>{t('assets.platform')}</span>
          <span>{kindName(asset.platform, t)}</span>
          {ports.length > 0 ? (
            <>
              <span>{t('trm.protocols')}</span>
              <span>{ports.join(' · ')}</span>
            </>
          ) : (
            <>
              <span>{t('trm.sshPort')}</span>
              <span>{asset.ssh_port}</span>
            </>
          )}
          <span>{t('accounts.title')}</span>
          <span>{names.join(' · ')}</span>
        </div>
        <div className="ws-actions">
          {modes.map((m, i) => {
            const c = defaultAccount(asset, m);
            return (
              <button key={m} className={`btn wide${i === 0 ? ' pri' : ''}`} type="button" disabled={!c} onClick={() => { if (c) onDirect(asset, m, c); }}>
                {t(MODE_AS[m], { account: c?.username ?? '—' })}
              </button>
            );
          })}
          <button className={`btn wide${modes.length === 0 ? ' pri' : ''}`} type="button" onClick={() => { onChoose(asset); }}>
            {t(modes.length === 0 && hasNative(asset) ? 'trm.nativeOther' : 'trm.other')}
          </button>
        </div>
        <OpenSessions title={t('trm.openOnAsset', { n: sessions.length })} tabs={sessions} verb="trm.bringBack" onPick={onShow} />
      </div>
    </section>
  );
}

/** Waves from a point: the broadcast (ADR-0148), in the colour of the text. */
function CastIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="1.3" aria-hidden="true">
      <circle cx="3" cy="7" r="1.4" fill="currentColor" stroke="none" />
      <path d="M6 4.2a4 4 0 0 1 0 5.6M8.6 2.4a6.6 6.6 0 0 1 0 9.2M11.2 0.8a9 9 0 0 1 0 12.4" />
    </svg>
  );
}

/** The role of a tab in the broadcast, on the tab. */
function CastMark({ role }: { role: 'source' | 'target' | '' }) {
  const t = useT();
  if (!role) return null;
  return (
    <span className={`cast-mark ${role}`} title={t(role === 'source' ? 'trm.cast.source' : 'trm.cast.target')}>
      {role === 'source' ? <CastIcon /> : '›'}
    </span>
  );
}

/** The menu of a tab, at the pointer; Escape, a click elsewhere or a choice closes it. */
function TabMenu({ label, x, y, items, onClose }: { label: string; x: number; y: number; items: { label: string; run: () => void; sep?: boolean }[]; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
    const away = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) onClose();
    };
    document.addEventListener('mousedown', away);
    return () => { document.removeEventListener('mousedown', away); };
  }, [onClose]);
  // Kept inside the window.
  const left = Math.min(x, window.innerWidth - 240);
  const top = Math.min(y, window.innerHeight - 40 - items.length * 30);
  return (
    <div
      ref={ref}
      className="tab-menu"
      role="menu"
      aria-label={label}
      style={{ left: Math.max(0, left), top: Math.max(0, top) }}
      onKeyDown={(e) => {
        const all = [...(ref.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];
        const at = all.indexOf(document.activeElement as HTMLElement);
        if (e.key === 'Escape' || e.key === 'Tab') {
          e.preventDefault();
          onClose();
        } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          e.preventDefault();
          all[(at + (e.key === 'ArrowDown' ? 1 : all.length - 1)) % all.length]?.focus();
        }
      }}
    >
      {items.map((it, i) => (
        <button
          key={it.label}
          type="button"
          role="menuitem"
          className={it.sep && i > 0 ? 'sep' : undefined}
          onClick={() => {
            onClose();
            it.run();
          }}
        >
          {it.label}
        </button>
      ))}
    </div>
  );
}

/** Chooses the terminals a broadcast reaches, at most MAX_TARGETS. */
function CastDialog({
  source,
  terminals,
  chosen,
  onChange,
  onStart,
  onClose,
}: {
  source: Tab | undefined;
  terminals: readonly Tab[];
  chosen: readonly string[];
  onChange: (targets: string[]) => void;
  onStart: () => void;
  onClose: () => void;
}) {
  const t = useT();
  const title = useId();
  if (!source) return null;
  return (
    <div className="overlay" onClick={onClose}>
      <form
        className="dialog cast-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby={title}
        onClick={(e) => { e.stopPropagation(); }}
        onSubmit={(e) => {
          e.preventDefault();
          if (chosen.length > 0) onStart();
        }}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.stopPropagation();
            onClose();
          }
        }}
      >
        <div className="dialog-head">
          <CastIcon />
          <b id={title}>{t('trm.cast.title', { source: tabName(source) })}</b>
          <Info text={t('trm.cast.info')} />
          <button type="button" className="x r" aria-label={t('common.close')} onClick={onClose}>
            ×
          </button>
        </div>
        {terminals.length === 0 ? (
          <p className="d">{t('trm.cast.none')}</p>
        ) : (
          <fieldset className="cast-list">
            <legend className="f">{t('trm.cast.pick', { n: chosen.length, max: MAX_TARGETS })}</legend>
            {terminals.map((x, i) => {
              const on = chosen.includes(x.key);
              return (
                <label key={x.key} className={on ? 'on' : undefined}>
                  <input
                    type="checkbox"
                    checked={on}
                    autoFocus={i === 0}
                    disabled={!on && chosen.length >= MAX_TARGETS}
                    onChange={() => { onChange(toggle(chosen, x.key)); }}
                  />
                  <TabMark tab={x} />
                  <span className="b">{tabName(x)}</span>
                  {MODE_TAG[x.mode] && <span className="f">{MODE_TAG[x.mode]}</span>}
                </label>
              );
            })}
          </fieldset>
        )}
        <div className="actions">
          <button className="btn pri" type="submit" disabled={chosen.length === 0}>
            {t('trm.cast.go')}
          </button>
          <button className="btn" type="button" onClick={onClose}>
            {t('common.cancel')} <kbd>{t('trm.esc')}</kbd>
          </button>
        </div>
      </form>
    </div>
  );
}

/** The four layouts drawn as their panes, in the colour of the text. */
function LayoutIcon({ layout }: { layout: Layout }) {
  const n = SLOTS[layout];
  return (
    <svg width="16" height="12" viewBox="0 0 16 12" aria-hidden="true" focusable="false">
      <rect x="0.5" y="0.5" width="15" height="11" fill="none" stroke="currentColor" />
      {(layout === 'cols' || n === 4) && <line x1="8" y1="0.5" x2="8" y2="11.5" stroke="currentColor" />}
      {(layout === 'rows' || n === 4) && <line x1="0.5" y1="6" x2="15.5" y2="6" stroke="currentColor" />}
    </svg>
  );
}

/**
 * The terminal space (EP-SSH-02): on the left the recent connections, the
 * tree of the assets the user may open and the favourites; in the middle
 * one tab per open session; on the right the active session, or the
 * selected asset; at the bottom a status line. A double click opens the
 * remembered choice, or the window that picks the mode and the account;
 * a right click always opens that window. Reopening the same asset, mode
 * and account brings its tab back. The middle can be cut in two or four
 * panes (lib/split.ts), each showing a tab with its own connection.
 */
function Workspace({ org, theme, user, data }: { org: string; theme: TerminalThemeInfo; user: string; data: MyTargets }) {
  const t = useT();
  const { session } = useSession();
  const suggestions = session.preferences.terminal_suggestions;
  const { recent, add } = useRecent(org);
  const { favs, toggle } = useFavorites(org);
  const { auto, remember } = useAutoConnect(org);
  const byId = new Map(data.assets.map((a) => [a.id, a]));
  // Arriving with ?asset=…&account=… (from "my access") opens that session;
  // with ?asset=… alone, the connection window.
  const [params, setParams] = useSearchParams();
  const [arrival] = useState(() => {
    // By ID, as "my access" links, or by name, as a person types it.
    const wanted = params.get('asset') ?? '';
    const asset = byId.get(wanted) ?? data.assets.find((a) => a.name.toLowerCase() === wanted.toLowerCase());
    // ?mode=sftp opens files, telnet a Telnet shell, rdp or vnc a desktop,
    // web a web interface, sql the workbench (?view=gui in its graphical
    // mode), from "my access".
    const asked = params.get('mode');
    const mode: Mode =
      asked === 'sftp' || asked === 'telnet' || asked === 'rdp' || asked === 'vnc' || asked === 'web' || asked === 'sql' ? asked : 'ssh';
    // By ID, as "my access" links, or by name.
    const wantedAccount = params.get('account');
    const account = asset && accountsFor(asset, mode).find((c) => (c.id === wantedAccount || c.username === wantedAccount) && allows(c, mode));
    if (!asset) return { selected: '', dialog: null, tabs: [], active: '' };
    if (!account) return { selected: asset.id, dialog: asset, tabs: [], active: '' };
    const key = tabKey(asset.name, mode, account.username);
    const view = params.get('view');
    const tab: Tab = {
      key,
      n: 1,
      assetId: asset.id,
      asset: asset.name,
      platform: asset.platform,
      account: account.username,
      mode,
      ...(mode === 'sql' ? { protocol: protocolOf(asset, 'sql') ?? '' } : {}),
      ...(view === 'gui' || view === 'cli' ? { view } : {}),
      attempt: 0,
      state: { kind: 'connecting' },
    };
    return { selected: asset.id, dialog: null, tabs: [tab], active: key };
  });
  useEffect(() => {
    if (params.has('asset')) setParams({}, { replace: true });
    // Only once, on arrival.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const [selected, setSelected] = useState(arrival.selected);
  const [dialog, setDialog] = useState<MyTargetAsset | null>(arrival.dialog);
  const [tabs, setTabs] = useState<Tab[]>(arrival.tabs);
  // Which tab each pane shows (lib/split.ts); the active tab is the one
  // of the pane with the keys.
  // The layout and the divider positions come back from the last visit.
  const [saved, save] = useSavedSplit(user, org);
  const [split, setSplit] = useState<Split>(() => relayout(single(arrival.active), saved.layout, arrival.tabs.map((x) => x.key)));
  // Live while a divider is dragged, remembered when it is let go.
  const [sizes, setSizes] = useState<Sizes>(saved.sizes);
  const [zoom, setZoom] = useState(false);
  // A pane to give the keys to once drawn: after a shortcut, a drop…
  const [focusAsk, setFocusAsk] = useState(0);
  const active = focused(split);
  // With no session open, the space is the new session page whatever the layout.
  const many = split.panes.length > 1 && !zoom && tabs.length > 0;
  const [left, setLeft] = useState(true);
  // The session panel opens on demand: the terminals take the room.
  const [right, setRight] = useState(false);
  // The broadcast (ADR-0148), the window that chooses its targets, the
  // menu of a tab, and how to type in each open terminal.
  const [cast, setCast] = useState<Cast | null>(null);
  const [picking, setPicking] = useState<{ source: string; targets: string[] } | null>(null);
  const [menu, setMenu] = useState<{ key: string; x: number; y: number } | null>(null);
  const feeds = useRef(new Map<string, (typed: Typed) => void>());
  const castRef = useRef(cast);
  useEffect(() => {
    castRef.current = cast;
  });
  /** What the source typed, typed in each target. */
  const broadcastTyped = (typed: Typed) => {
    for (const k of castRef.current?.targets ?? []) feeds.current.get(k)?.(typed);
  };
  const feedOf = (key: string) => (feed: ((typed: Typed) => void) | null) => {
    if (feed) feeds.current.set(key, feed);
    else feeds.current.delete(key);
  };
  /** Starts (or changes) a broadcast and shows all of it on screen. */
  const broadcast = (source: string, targets: readonly string[]) => {
    setPicking(null);
    const c = start(source, targets, cast?.source === source ? cast.group : crypto.randomUUID());
    setCast(c);
    if (!c) return;
    setZoom(false);
    setSplit(castSplit(c));
    setFocusAsk((n) => n + 1);
  };

  const open = (asset: MyTargetAsset, mode: Mode, account: MyTargetAccount) => {
    setDialog(null);
    setSelected(asset.id);
    add({ asset: asset.id, mode, account: account.id });
    // Always a new session: one already open comes back from its tab, or
    // from the list of open sessions on the asset card and in a free pane.
    const key = tabKey(asset.name, mode, account.username);
    const target = { asset: asset.name, account: account.username, mode };
    const n = Math.max(0, ...tabs.filter((x) => sameTarget(x, target)).map((x) => x.n)) + 1;
    const protocol = mode === 'sql' ? { protocol: protocolOf(asset, 'sql') ?? '' } : {};
    setTabs([...tabs, { key, n, assetId: asset.id, platform: asset.platform, ...target, ...protocol, attempt: 0, state: { kind: 'connecting' } }]);
    setSplit((sp) => place(sp, key));
  };
  /** A double click: the remembered choice if it still holds, else the window. */
  const quick = (asset: MyTargetAsset) => {
    const choice = auto[asset.id];
    const account = choice && accountsFor(asset, choice.mode).find((c) => c.id === choice.account);
    if (choice && account && allows(account, choice.mode)) open(asset, choice.mode, account);
    else choose(asset);
  };
  const choose = (asset: MyTargetAsset) => {
    setSelected(asset.id);
    setDialog(asset);
  };
  const update = (key: string, fn: (x: Tab) => Tab) => {
    setTabs((all) => all.map((x) => (x.key === key ? fn(x) : x)));
  };
  const close = (key: string) => {
    setCast((c) => without(c, key));
    setTabs(tabs.filter((x) => x.key !== key));
    setSplit((sp) => closed(sp, key, tabs.map((x) => x.key)));
  };
  const toPane = (pane: number) => {
    setSplit((sp) => ({ ...sp, focus: pane }));
    setFocusAsk((n) => n + 1);
  };
  const cut = (layout: Layout) => {
    setZoom(false);
    setSplit((sp) => relayout(sp, layout, tabs.map((x) => x.key)));
    save({ layout, sizes });
    setFocusAsk((n) => n + 1);
  };
  const resize = (next: Sizes, keep: boolean) => {
    setSizes(next);
    if (keep) save({ layout: split.layout, sizes: next });
  };
  /** Ctrl+Shift+1…4, Ctrl+Shift+arrows and Ctrl+Shift+Enter, before the terminal takes them. */
  const onSplitKey = (e: KeyboardEvent) => {
    const k = splitKey(e);
    if (!k) return;
    if (k.kind !== 'layout' && split.panes.length < 2) return; // the shell's, then
    e.preventDefault();
    e.stopPropagation();
    if (k.kind === 'layout') cut(k.layout);
    else if (k.kind === 'zoom') {
      setZoom(!zoom);
      setFocusAsk((n) => n + 1);
    } else if (!zoom) toPane(neighbour(split, k.dir));
  };
  const mainRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!focusAsk) return;
    const pane = mainRef.current?.querySelector<HTMLElement>(`[data-pane="${String(split.focus)}"]`);
    const into = pane?.querySelector<HTMLElement>('.webterm-input, .desk-view, .wb-sql') ?? pane;
    into?.focus();
    // Only when asked: a session ready elsewhere must not take the keys.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusAsk]);
  const TAB_TYPE = 'application/x-bastionos-tab';
  const dropTo = (pane: number) => ({
    onDragOver: (e: DragEvent) => {
      if (e.dataTransfer.types.includes(TAB_TYPE)) e.preventDefault();
    },
    onDrop: (e: DragEvent) => {
      const key = e.dataTransfer.getData(TAB_TYPE);
      if (!key || !tabs.some((x) => x.key === key)) return;
      e.preventDefault();
      setSplit((sp) => put(sp, key, pane));
      setFocusAsk((n) => n + 1);
    },
  });
  /** A click or the focus in a pane gives it the keys. */
  const take = (pane: number) => {
    if (split.focus !== pane) setSplit((sp) => ({ ...sp, focus: pane }));
  };

  const current = tabs.find((x) => x.key === active);
  const recents = recent.flatMap((r) => {
    const asset = byId.get(r.asset);
    const account = asset && accountsFor(asset, r.mode).find((c) => c.id === r.account);
    return asset && account && allows(account, r.mode) ? [{ ...r, a: asset, c: account }] : [];
  });
  const favorites = favs.flatMap((id) => byId.get(id) ?? []);
  const connected = tabs.filter((x) => x.state.kind === 'open').length;

  return (
    <div className={`ws${left ? '' : ' no-left'}${right ? '' : ' no-right'}`}>
      <div className="ws-tabs">
        <button type="button" className="ws-toggle" aria-pressed={left} aria-label={t('trm.toggleTree')} title={t('trm.toggleTree')} onClick={() => { setLeft(!left); }}>
          ◧
        </button>
        <div className="sess-tabs" role="tablist" aria-label={t('trm.sessions')}>
          {tabs.map((x) => (
            <span
              key={x.key}
              className={`sess-tab${x.key === active ? ' on' : many && split.panes.includes(x.key) ? ' shown' : ''}${roleOf(cast, x.key) ? ` cast-${roleOf(cast, x.key)}` : ''}`}
            >
              <button
                type="button"
                role="tab"
                aria-haspopup="menu"
                onContextMenu={(e) => {
                  e.preventDefault();
                  // From the keyboard (menu key, Shift+F10): under the tab.
                  const r = e.currentTarget.getBoundingClientRect();
                  setMenu({ key: x.key, x: e.clientX || r.left, y: e.clientY || r.bottom });
                }}
                id={`tab-${x.key}`}
                aria-selected={x.key === active}
                aria-controls={`panel-${x.key}`}
                draggable
                onDragStart={(e) => {
                  e.dataTransfer.setData(TAB_TYPE, x.key);
                  e.dataTransfer.effectAllowed = 'move';
                }}
                onClick={() => {
                  setZoom(false);
                  setSplit((sp) => show(sp, x.key));
                  setSelected(x.assetId);
                }}
              >
                <TabMark tab={x} />
                <span className="sess-name">{tabName(x)}</span>
                {MODE_TAG[x.mode] && <span className="f sess-mode">{MODE_TAG[x.mode]}</span>}
                {roleOf(cast, x.key) && <CastMark role={roleOf(cast, x.key)} />}
              </button>
              <button type="button" className="x" aria-label={t('trm.closeTab', { target: tabName(x) })} onClick={() => { close(x.key); }}>
                ×
              </button>
            </span>
          ))}
          <button
            type="button"
            className="sess-new"
            aria-label={t('trm.newTab')}
            title={t('trm.newTabHint')}
            aria-pressed={active === ''}
            onClick={() => {
              setZoom(false);
              setSplit((sp) => show(sp, ''));
              setFocusAsk((n) => n + 1);
            }}
          >
            +
          </button>
        </div>
        <button
          type="button"
          className={`ws-layout ws-cast${cast ? ' on' : ''}`}
          aria-pressed={cast !== null}
          aria-label={t('trm.cast.button')}
          title={cast ? t('trm.cast.stop') : current && isShell(current.mode) ? t('trm.cast.button') : t('trm.cast.notTerm')}
          disabled={!cast && !(current && isShell(current.mode))}
          onClick={() => {
            if (cast) setCast(null);
            else if (current) setPicking({ source: current.key, targets: [] });
          }}
        >
          <CastIcon />
        </button>
        <div className="ws-layouts" role="group" aria-label={t('trm.layout')}>
          {LAYOUTS.map((l, i) => (
            <button
              key={l}
              type="button"
              className="ws-layout"
              aria-pressed={split.layout === l}
              aria-label={t(`trm.layout.${l}`)}
              title={`${t(`trm.layout.${l}`)} · Ctrl+${t('trm.shift')}+${String(i + 1)}`}
              onClick={() => { cut(l); }}
            >
              <LayoutIcon layout={l} />
            </button>
          ))}
        </div>
        <button type="button" className="ws-toggle" aria-pressed={right} aria-label={t('trm.togglePanel')} title={t('trm.togglePanel')} onClick={() => { setRight(!right); }}>
          ◨
        </button>
      </div>

      {left && (
        <aside className="ws-left">
          <Section title={t('trm.recent')} count={recents.length}>
            {recents.length === 0 ? (
              <p className="f ws-list-empty">{t('trm.noRecent')}</p>
            ) : (
              <ul className="ws-list">
                {recents.map((r) => (
                  <li key={`${r.mode}:${r.account}@${r.asset}`}>
                    <button type="button" onClick={() => { open(r.a, r.mode, r.c); }} title={t('trm.open')}>
                      <AssetIcon platform={r.a.platform} size={14} />{' '}
                      <span className="b">
                        {r.c.username}@{r.a.name}
                      </span>{' '}
                      <span className="f">{r.mode.toUpperCase()}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Section>
          <Section title={t('trm.tree')} count={data.assets.length} grow>
            <TargetTree
              data={data}
              selected={selected}
              favs={favs}
              onSelect={(a) => { setSelected(a.id); }}
              onOpen={quick}
              onChoose={choose}
              onFav={(a) => { toggle(a.id); }}
            />
          </Section>
          <Section title={t('trm.favorites')} count={favorites.length}>
            {favorites.length === 0 ? (
              <p className="f ws-list-empty">{t('trm.noFavorites')}</p>
            ) : (
              <ul className="ws-list">
                {favorites.map((a) => (
                  <li key={a.id}>
                    <button
                      type="button"
                      onClick={() => { setSelected(a.id); }}
                      onDoubleClick={() => { quick(a); }}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        choose(a);
                      }}
                    >
                      <AssetIcon platform={a.platform} size={14} />{' '}
                      <span className="b">{a.name}</span> <span className="d">{a.address}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Section>
          <div className="ws-foot">
            <NoAccessList org={org} className="ws-noacc" />
          </div>
          <Section title={t('trm.keys')} folded>
            <div className="ws-help">
              <p className="f ws-hint">{t('trm.hint')}</p>
              <p className="f ws-hint">{t('trm.splitHint')}</p>
            </div>
          </Section>
        </aside>
      )}

      <div
        ref={mainRef}
        className={`ws-main split-${many ? split.layout : 'one'}`}
        style={many ? tracks(split.layout, sizes) : undefined}
        onKeyDownCapture={onSplitKey}
      >
        {many && (split.layout === 'cols' || split.layout === 'grid') && (
          <Divider axis="col" value={sizes.col} main={mainRef} onMove={(col, keep) => { resize({ ...sizes, col }, keep); }} />
        )}
        {many && (split.layout === 'rows' || split.layout === 'grid') && (
          <Divider axis="row" value={sizes.row} main={mainRef} onMove={(row, keep) => { resize({ ...sizes, row }, keep); }} />
        )}
        {!many && !current && (
          <div className="ws-empty pane slot-0" data-pane={split.focus} tabIndex={-1} role="region" aria-label={t('trm.newTab')}>
            {tabs.length > 0 ? <h2 className="ws-empty-title">{t('trm.newTab')}</h2> : <p className="d">{t('trm.noneOpen')}</p>}
            <p className="d">{t('trm.empty')}</p>
            <TargetForm />
            <OpenSessions title={t('trm.openElsewhere')} tabs={tabs} verb="trm.showHere" onPick={(k) => { setSplit((sp) => show(sp, k)); setFocusAsk((n) => n + 1); }} />
          </div>
        )}
        {many &&
          split.panes.map((k, i) =>
            k ? null : (
              <div
                key={`empty-${String(i)}`}
                className={`ws-pane-free pane slot-${String(i)}${i === split.focus ? ' on' : ''}`}
                data-pane={i}
                tabIndex={-1}
                role="region"
                aria-label={t('trm.freePane', { n: i + 1 })}
                onFocus={() => { take(i); }}
                onMouseDown={() => { take(i); }}
                {...dropTo(i)}
              >
                <p className="d">{t('trm.freePaneHint')}</p>
                <OpenSessions
                  title={t('trm.openElsewhere')}
                  tabs={tabs.filter((x) => !split.panes.includes(x.key))}
                  verb="trm.showHere"
                  onPick={(k) => { setSplit((sp) => put(sp, k, i)); setFocusAsk((n) => n + 1); }}
                />
              </div>
            ),
          )}
        {tabs.map((x) => {
          const line = stateLine(t, x.state);
          const done = x.state.kind === 'ended' || x.state.kind === 'refused';
          const pane = split.panes.indexOf(x.key);
          const shown = pane >= 0 && (!zoom || pane === split.focus);
          const slot = zoom ? 0 : pane;
          const follow = (s: TermState) => {
            update(x.key, (y) => ({ ...y, state: s }));
            // A terminal whose session ended leaves the broadcast: keys typed
            // in a dead source must not run unseen on the targets.
            if (s.kind === 'ended' || s.kind === 'refused') setCast((c) => without(c, x.key));
          };
          // Hide and disconnect, after the session's own tools.
          const own = (
            <>
              {many && (
                <button type="button" className="btn" title={t('trm.hideHint')} onClick={() => { setSplit((sp) => ({ ...sp, panes: sp.panes.map((k) => (k === x.key ? '' : k)) })); }}>
                  {t('trm.hide')}
                </button>
              )}
              <button type="button" className="btn kill" onClick={() => { close(x.key); }}>
                {t('trm.disconnect')}
              </button>
            </>
          );
          return (
            <div
              key={x.key}
              id={`panel-${x.key}`}
              role="tabpanel"
              aria-labelledby={`tab-${x.key}`}
              className={`${isApp(x.mode) ? 'ws-app' : 'webterm-page'} pane slot-${String(Math.max(slot, 0))}${many && pane === split.focus ? ' on' : ''}${roleOf(cast, x.key) ? ` cast-${roleOf(cast, x.key)}` : ''}`}
              data-pane={shown ? pane : undefined}
              // A file browser has no keyboard field: the pane itself takes the keys.
              tabIndex={-1}
              hidden={!shown}
              onFocus={() => { if (shown) take(pane); }}
              onMouseDown={() => { if (shown) take(pane); }}
              {...(shown ? dropTo(pane) : {})}
            >
              {x.mode === 'rdp' || x.mode === 'vnc' || x.mode === 'web' ? (
                <DesktopView org={org} mode={x.mode} asset={x.asset} account={x.account} onState={(s) => { follow(fromDesktop(s)); }} extra={own} focusOnReady={x.key === active} />
              ) : x.mode === 'sql' ? (
                <Workbench
                  org={org}
                  asset={x.asset}
                  account={x.account}
                  oracle={x.protocol === 'oracle'}
                  {...(x.view ? { mode: x.view } : {})}
                  onState={(s) => { follow(fromWorkbench(s, `${x.account}@${x.asset}`)); }}
                  extra={own}
                />
              ) : (
                <>
                  <div className="webterm-bar">
                    {many && (
                      <b className="pane-name">
                        {tabName(x)}
                      </b>
                    )}
                    <span className={line.tone} role="status">
                      {line.text}
                    </span>
                    {cast && roleOf(cast, x.key) === 'source' && (
                      <span className="cast-chip" title={t('trm.cast.chipHint', { n: cast.targets.length })}>
                        <CastIcon />
                        {t('trm.cast.chip', { n: cast.targets.length })}
                        <button type="button" className="x" aria-label={t('trm.cast.stop')} title={t('trm.cast.stop')} onClick={() => { setCast(null); }}>
                          ×
                        </button>
                      </span>
                    )}
                    {cast && roleOf(cast, x.key) === 'target' && (
                      <span className="cast-chip tgt">
                        {t('trm.cast.target')}
                        <button type="button" className="x" aria-label={t('trm.cast.leave')} title={t('trm.cast.leave')} onClick={() => { setCast((c) => without(c, x.key)); }}>
                          ×
                        </button>
                      </span>
                    )}
                    <span className="r actions">
                      {done && (
                        <button type="button" className="btn" onClick={() => { update(x.key, (y) => ({ ...y, attempt: y.attempt + 1, state: { kind: 'connecting' } })); }}>
                          {t('term.reconnect')}
                        </button>
                      )}
                      {own}
                    </span>
                  </div>
                  {x.mode === 'sftp' ? (
                    <FileBrowser key={x.attempt} org={org} account={x.account} asset={x.asset} attempt={x.attempt} onState={follow} />
                  ) : (
                    <WebTerminal
                      org={org}
                      account={x.account}
                      asset={x.asset}
                      theme={theme}
                      suggestions={suggestions}
                      attempt={x.attempt}
                      telnet={x.mode === 'telnet'}
                      focusOnReady={x.key === active}
                      broadcast={groupOf(cast, x.key)}
                      onTyped={roleOf(cast, x.key) === 'source' ? broadcastTyped : undefined}
                      onFeed={feedOf(x.key)}
                      onState={follow}
                    />
                  )}
                </>
              )}
            </div>
          );
        })}
      </div>

      {right && (
        <aside className="ws-right">
          <SessionPanel
            tab={current}
            asset={byId.get(current?.assetId ?? selected)}
            sessions={tabs.filter((x) => x.assetId === selected)}
            onDirect={open}
            onChoose={choose}
            onShow={(k) => {
              setSplit((sp) => show(sp, k));
              setFocusAsk((n) => n + 1);
            }}
          />
        </aside>
      )}

      <div className="ws-status" aria-label={t('trm.statusLine')}>
        <span>{t('trm.signedIn', { name: user })}</span>
        <span>{current ? `${current.account}@${current.asset}` : '—'}</span>
        {current && <span>{current.mode.toUpperCase()}</span>}
        {many && <span>{t('trm.paneCount', { n: split.panes.filter(Boolean).length, of: split.panes.length })}</span>}
        {zoom && <span className="hi">{t('trm.zoomed')}</span>}
        {cast && (
          <span className="hi">
            {t('trm.cast.status', { source: tabName(tabs.find((x) => x.key === cast.source) ?? { asset: '?', account: '?', n: 1 }), n: cast.targets.length })}
          </span>
        )}
        <span className="r">{t('trm.tabCount', { n: tabs.length })}</span>
        <span className={connected > 0 ? 'go' : ''}>{t('trm.connectedCount', { n: connected })}</span>
        <span className="f" title={t('trm.soon')}>
          {t('trm.transfers')}
        </span>
      </div>

      {menu && (() => {
        const x = tabs.find((y) => y.key === menu.key);
        if (!x) return null;
        const role = roleOf(cast, x.key);
        const asset = byId.get(x.assetId);
        const account = asset && accountsFor(asset, x.mode).find((c) => c.username === x.account);
        const items: { label: string; run: () => void; sep?: boolean }[] = [];
        if (asset && account && allows(account, x.mode)) items.push({ label: t('trm.menu.duplicate'), run: () => { open(asset, x.mode, account); } });
        if (!isApp(x.mode)) items.push({ label: t('trm.menu.reconnect'), run: () => { update(x.key, (y) => ({ ...y, attempt: y.attempt + 1, state: { kind: 'connecting' } })); } });
        if (isShell(x.mode)) {
          if (role === 'source') {
            items.push({ label: t('trm.cast.targets'), run: () => { setPicking({ source: x.key, targets: cast?.targets ?? [] }); }, sep: true });
            items.push({ label: t('trm.cast.stop'), run: () => { setCast(null); } });
          } else {
            items.push({ label: t('trm.cast.from'), run: () => { setPicking({ source: x.key, targets: [] }); }, sep: true });
            if (role === 'target') items.push({ label: t('trm.cast.leave'), run: () => { setCast((c) => without(c, x.key)); } });
          }
        }
        items.push({ label: t('trm.menu.close'), run: () => { close(x.key); }, sep: true });
        return (
          <TabMenu
            label={t('trm.menu', { target: tabName(x) })}
            x={menu.x}
            y={menu.y}
            items={items}
            onClose={() => { setMenu(null); }}
          />
        );
      })()}

      {picking && (
        <CastDialog
          source={tabs.find((x) => x.key === picking.source)}
          terminals={tabs.filter((x) => isShell(x.mode) && x.key !== picking.source)}
          chosen={picking.targets}
          onChange={(targets) => { setPicking({ ...picking, targets }); }}
          onStart={() => { broadcast(picking.source, picking.targets); }}
          onClose={() => { setPicking(null); }}
        />
      )}

      {dialog && (
        <ConnectDialog
          org={org}
          asset={dialog}
          user={user}
          gateway={data.ssh_gateway}
          remembered={auto[dialog.id]}
          onOpen={(mode, account) => { open(dialog, mode, account); }}
          onRemember={(choice) => { remember(dialog.id, choice); }}
          onClose={() => { setDialog(null); }}
        />
      )}
    </div>
  );
}

/**
 * The line between two panes. Drag it to share the space differently,
 * double click it to share it equally again; with the keys, the arrows
 * move it and Home brings it back to the middle.
 */
function Divider({
  axis,
  value,
  main,
  onMove,
}: {
  axis: 'col' | 'row';
  value: number;
  main: { current: HTMLDivElement | null };
  /** keep: the move is over, remember it. */
  onMove: (f: number, keep: boolean) => void;
}) {
  const t = useT();
  const drag = useRef(false);
  const at = (e: PointerEvent) => {
    const r = main.current?.getBoundingClientRect();
    if (!r?.width || !r.height) return value;
    return share(axis === 'col' ? (e.clientX - r.left) / r.width : (e.clientY - r.top) / r.height);
  };
  const pct = Math.round(value * 100);
  // The drag follows the pointer outside the divider. Not every
  // environment has pointer capture (jsdom): the drag still works over it.
  const capture = (e: PointerEvent<HTMLDivElement>, on: boolean) => {
    const el: Partial<Pick<HTMLElement, 'setPointerCapture' | 'releasePointerCapture'>> = e.currentTarget;
    if (on) el.setPointerCapture?.(e.pointerId);
    else el.releasePointerCapture?.(e.pointerId);
  };
  return (
    <div
      role="separator"
      aria-orientation={axis === 'col' ? 'vertical' : 'horizontal'}
      aria-label={t(axis === 'col' ? 'trm.dividerCol' : 'trm.dividerRow')}
      aria-valuemin={15}
      aria-valuemax={85}
      aria-valuenow={pct}
      title={t('trm.dividerHint')}
      tabIndex={0}
      className={`ws-divider ${axis}`}
      style={axis === 'col' ? { left: `${String(value * 100)}%` } : { top: `${String(value * 100)}%` }}
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        e.preventDefault();
        drag.current = true;
        capture(e, true);
      }}
      onPointerMove={(e) => {
        if (drag.current) onMove(at(e), false);
      }}
      onPointerUp={(e) => {
        if (!drag.current) return;
        drag.current = false;
        capture(e, false);
        onMove(at(e), true);
      }}
      onPointerCancel={() => {
        drag.current = false;
        onMove(value, true);
      }}
      onDoubleClick={() => { onMove(EQUAL[axis], true); }}
      onKeyDown={(e) => {
        const back = axis === 'col' ? 'ArrowLeft' : 'ArrowUp';
        const forth = axis === 'col' ? 'ArrowRight' : 'ArrowDown';
        if (e.ctrlKey || e.altKey || e.metaKey) return;
        if (e.key === back || e.key === forth) onMove(share(value + (e.key === back ? -0.05 : 0.05)), true);
        else if (e.key === 'Home') onMove(EQUAL[axis], true);
        else return;
        e.preventDefault();
        e.stopPropagation();
      }}
    />
  );
}

function TerminalSpace({ org, theme, user }: { org: string; theme: TerminalThemeInfo; user: string }) {
  const t = useT();
  // Everything the user may open, whatever the protocol, in one tree.
  const all = useAllAccess(org);
  // Telnet targets (ADR-0074): whether each offers SSH too, for the command of an SSH client.
  const telnet = useMyTargets(org, 'telnet');
  if (all.isPending || telnet.isPending) return <Loading />;
  if (all.isError) return notMember(all.error) ? <p className="d">{t('acc.notMember')}</p> : <ErrorLine error={all.error} />;
  return <Workspace org={org} theme={theme} user={user} data={fromAccess(all.data, telnet.data)} />;
}

export function TerminalPage() {
  const t = useT();
  const { session, org } = useSession();
  const theme = TERMINAL_THEMES.find((th) => th.id === session.preferences.terminal_theme) ?? TERMINAL_THEMES[0];
  return (
    <>
      <h1 className="sr-only">{t('term.title')}</h1>
      {!org || !theme ? (
        <p className="d pad">{t('home.noOrg')}</p>
      ) : (
        <TerminalSpace key={org.id} org={org.id} theme={theme} user={session.user.username} />
      )}
    </>
  );
}
