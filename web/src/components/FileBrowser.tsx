// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useRef, useState, type SyntheticEvent } from 'react';
import { FileChannel, FileOpError, humanSize, join, parentOf, validName, type FileEntry, type Listing } from '../lib/files';
import { ApiError } from '../lib/http';
import { useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { createTicket, parseControl, terminalURL } from '../lib/terminal';
import type { TermState } from './WebTerminal';
import { Watermark } from './Watermark';

/** A transfer shown under the list. */
interface Transfer {
  key: number;
  name: string;
  way: 'up' | 'down';
  done: number;
  total: number;
  state: 'running' | 'ok' | 'error';
  error?: Key;
}

const ERRORS: Record<string, Key> = {
  denied: 'files.err.denied',
  not_found: 'files.err.notFound',
  closed: 'files.err.closed',
  failed: 'files.err.failed',
};

function errorKey(e: unknown): Key {
  return (e instanceof FileOpError && ERRORS[e.code]) || 'files.err.failed';
}

/** Hands a blob to the browser as a file to save. */
function save(blob: Blob, name: string) {
  if (typeof URL.createObjectURL !== 'function') return;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => { URL.revokeObjectURL(url); }, 10_000);
}

/**
 * Files on account@asset through the SSH gateway (EP-SSH-03): a list of
 * the current directory, with download, upload, new folder, rename and
 * delete as the access policies allow. Every operation is checked and
 * audited by the gateway, as for an SFTP client.
 */
export function FileBrowser({
  org,
  account,
  asset,
  attempt,
  onState,
}: {
  org: string;
  account: string;
  asset: string;
  /** Changing it opens a new connection. */
  attempt: number;
  onState: (s: TermState) => void;
}) {
  const t = useT();
  const stateRef = useRef(onState);
  useEffect(() => {
    stateRef.current = onState;
  });
  const [channel, setChannel] = useState<FileChannel | null>(null);
  const [may, setMay] = useState({ download: false, upload: false });
  const [listing, setListing] = useState<Listing | null>(null);
  const [path, setPath] = useState('');
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Key | null>(null);
  const [newDir, setNewDir] = useState<string | null>(null);
  const [renaming, setRenaming] = useState<{ from: string; to: string } | null>(null);
  const [deleting, setDeleting] = useState('');
  const [transfers, setTransfers] = useState<Transfer[]>([]);
  const uploadRef = useRef<HTMLInputElement>(null);
  const seq = useRef(0);
  const lastRead = useRef(0);

  /** Reads directory p; only the latest read is shown. */
  const read = (ch: FileChannel, p: string) => {
    const n = ++lastRead.current;
    setPath(p);
    setTyped(p);
    setBusy(true);
    setDeleting('');
    setRenaming(null);
    ch.list(p).then(
      (l) => {
        if (n !== lastRead.current) return;
        setListing(l);
        setError(null);
        setBusy(false);
      },
      (e: unknown) => {
        if (n !== lastRead.current) return;
        setError(errorKey(e));
        setBusy(false);
      },
    );
  };
  const readRef = useRef(read);
  useEffect(() => {
    readRef.current = read;
  });

  useEffect(() => {
    let closed = false;
    const report = (s: TermState) => {
      if (!closed) stateRef.current(s);
    };
    report({ kind: 'connecting' });
    let ws: WebSocket | null = null;
    let ch: FileChannel | null = null;
    let ended = false;
    createTicket(org, account, asset, 'sftp').then(
      (ticket) => {
        if (closed) return;
        const sock = new WebSocket(terminalURL());
        ws = sock;
        sock.binaryType = 'arraybuffer';
        sock.onopen = () => {
          sock.send(JSON.stringify({ type: 'start', ticket: ticket.ticket }));
        };
        sock.onmessage = (ev: MessageEvent<ArrayBuffer | string>) => {
          if (typeof ev.data !== 'string') {
            ch?.binary(ev.data);
            return;
          }
          if (ch?.text(ev.data)) return;
          const m = parseControl(ev.data);
          if (!m) return;
          if (m.type === 'ready') {
            ch = new FileChannel(
              (s) => { sock.send(s); },
              (b) => { sock.send(b); },
              () => sock.bufferedAmount,
            );
            setChannel(ch);
            setMay({ download: m.actions?.includes('download') ?? false, upload: m.actions?.includes('upload') ?? false });
            readRef.current(ch, m.home || '/');
            report({
              kind: 'open',
              target: `${m.account ?? ticket.account_username}@${m.asset ?? ticket.asset_name}`,
              connection: m.connection,
              recorded: false,
              since: Date.now(),
            });
          } else if (m.type === 'exit') {
            ended = true;
            ch?.close();
            report({ kind: 'ended', reason: m.reason ?? 'target_closed' });
          } else {
            ended = true;
            ch?.close();
            report({ kind: 'refused', code: m.code });
          }
        };
        sock.onclose = () => {
          ch?.close();
          if (!ended) {
            ended = true;
            report({ kind: 'refused', code: 'CONNECTION_LOST' });
          }
        };
      },
      (err: unknown) => {
        report({ kind: 'refused', code: err instanceof ApiError ? err.code : 'UNAVAILABLE' });
      },
    );
    return () => {
      closed = true;
      ch?.close();
      if (ws) {
        ws.onclose = null;
        ws.onmessage = null;
        ws.close();
      }
    };
  }, [org, account, asset, attempt]);

  const go = (p: string) => {
    if (channel) read(channel, p);
  };
  // Row actions, uploads and new folders apply to the folder listed, not
  // to one still being read (or that could not be read).
  const dir = listing?.path ?? path;
  const refresh = () => { go(dir); };
  const act = (op: Promise<void>) => {
    op.then(refresh, (e: unknown) => { setError(errorKey(e)); });
  };
  const track = (name: string, way: Transfer['way']) => {
    const key = ++seq.current;
    setTransfers((all) => [{ key, name, way, done: 0, total: 0, state: 'running' as const }, ...all].slice(0, 8));
    const set = (fn: (x: Transfer) => Transfer) => {
      setTransfers((all) => all.map((x) => (x.key === key ? fn(x) : x)));
    };
    return {
      progress: (done: number, total: number) => { set((x) => ({ ...x, done, total })); },
      ok: () => { set((x) => ({ ...x, state: 'ok', done: x.total })); },
      fail: (e: unknown) => { set((x) => ({ ...x, state: 'error', error: errorKey(e) })); },
    };
  };

  const download = (f: FileEntry) => {
    if (!channel) return;
    const tr = track(f.name, 'down');
    channel.get(join(dir, f.name), tr.progress).then(
      (blob) => {
        tr.ok();
        save(blob, f.name);
      },
      tr.fail,
    );
  };
  const upload = (files: FileList | null) => {
    if (!channel || !files) return;
    const to = dir;
    for (const file of Array.from(files)) {
      const tr = track(file.name, 'up');
      channel.put(join(to, file.name), file, tr.progress).then(
        () => {
          tr.ok();
          if (to === dir) refresh();
        },
        tr.fail,
      );
    }
    if (uploadRef.current) uploadRef.current.value = '';
  };
  const submitDir = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!channel || newDir === null) return;
    const name = newDir.trim();
    if (!validName(name)) {
      setError('files.err.name');
      return;
    }
    setNewDir(null);
    act(channel.mkdir(join(dir, name)));
  };
  const submitRename = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!channel || !renaming) return;
    const name = renaming.to.trim();
    if (!validName(name)) {
      setError('files.err.name');
      return;
    }
    setRenaming(null);
    if (name !== renaming.from) act(channel.rename(join(dir, renaming.from), join(dir, name)));
  };

  if (!channel) return <div className="files" />;
  const entries = listing?.entries ?? [];
  const sorted = [...entries].sort((a, b) => (a.dir === b.dir ? a.name.localeCompare(b.name) : a.dir ? -1 : 1));
  return (
    <div className="files" aria-label={t('files.label', { target: `${account}@${asset}` })} role="region">
      <Watermark org={org} detail={`${account}@${asset}`} />
      <form
        className="files-bar"
        onSubmit={(e) => {
          e.preventDefault();
          const p = typed.trim();
          if (p.startsWith('/')) go(p);
          else setError('files.err.absolute');
        }}
      >
        <button type="button" className="btn" disabled={path === '/'} onClick={() => { go(parentOf(path)); }} aria-label={t('files.up')} title={t('files.up')}>
          ↑
        </button>
        <input className="files-path" value={typed} onChange={(e) => { setTyped(e.target.value); }} aria-label={t('files.path')} maxLength={4096} spellCheck={false} />
        <button type="button" className="btn" onClick={refresh} aria-label={t('files.refresh')} title={t('files.refresh')}>
          ⟳
        </button>
        {may.upload && (
          <>
            <button type="button" className="btn" onClick={() => { setNewDir(''); }}>
              {t('files.newDir')}
            </button>
            <button type="button" className="btn pri" onClick={() => uploadRef.current?.click()}>
              {t('files.upload')}
            </button>
            <input
              ref={uploadRef}
              type="file"
              multiple
              hidden
              aria-label={t('files.uploadInput')}
              onChange={(e) => { upload(e.target.files); }}
            />
          </>
        )}
      </form>
      {newDir !== null && (
        <form className="files-bar" onSubmit={submitDir}>
          <input
            autoFocus
            value={newDir}
            onChange={(e) => { setNewDir(e.target.value); }}
            aria-label={t('files.newDirName')}
            placeholder={t('files.newDirName')}
            maxLength={255}
          />
          <button type="submit" className="btn pri">
            {t('files.create')}
          </button>
          <button type="button" className="btn" onClick={() => { setNewDir(null); }}>
            {t('common.cancel')}
          </button>
        </form>
      )}
      {error && (
        <p className="bad" role="alert">
          {t(error)}
        </p>
      )}
      <div className="files-list wrap">
        <table>
          <thead>
            <tr>
              <th>{t('files.name')}</th>
              <th className="num">{t('files.size')}</th>
              <th>{t('files.modified')}</th>
              <th>{t('files.mode')}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {dir !== '/' && (
              <tr>
                <td colSpan={5}>
                  <button type="button" className="link" onClick={() => { go(parentOf(dir)); }}>
                    ../
                  </button>
                </td>
              </tr>
            )}
            {sorted.map((f) => (
              <tr key={f.name}>
                <td className="path">
                  {renaming?.from === f.name ? (
                    <form className="files-rename" onSubmit={submitRename}>
                      <input
                        autoFocus
                        value={renaming.to}
                        onChange={(e) => { setRenaming({ from: f.name, to: e.target.value }); }}
                        aria-label={t('files.newName', { name: f.name })}
                        maxLength={255}
                        onKeyDown={(e) => {
                          if (e.key === 'Escape') setRenaming(null);
                        }}
                      />
                      <button type="submit" className="btn">
                        {t('files.rename')}
                      </button>
                    </form>
                  ) : f.dir ? (
                    <button type="button" className="link" onClick={() => { go(join(dir, f.name)); }}>
                      {f.name}/
                    </button>
                  ) : (
                    <span>
                      {f.name}
                      {f.link ? <span className="f"> @</span> : null}
                    </span>
                  )}
                </td>
                <td className="d num">{f.dir ? '' : humanSize(f.size)}</td>
                <td className="d">{f.mtime.slice(0, 16).replace('T', ' ')}</td>
                <td className="d mono">{f.mode}</td>
                <td className="actions">
                  {!f.dir && may.download && (
                    <button type="button" className="btn" onClick={() => { download(f); }} aria-label={t('files.downloadName', { name: f.name })}>
                      {t('files.download')}
                    </button>
                  )}
                  {may.upload && (
                    <>
                      <button type="button" className="btn" onClick={() => { setRenaming({ from: f.name, to: f.name }); }} aria-label={t('files.renameName', { name: f.name })}>
                        {t('files.rename')}
                      </button>
                      {deleting === f.name ? (
                        <button
                          type="button"
                          className="btn kill"
                          onClick={() => {
                            setDeleting('');
                            act(channel.remove(join(dir, f.name), f.dir));
                          }}
                        >
                          {t('files.confirmDelete')}
                        </button>
                      ) : (
                        <button type="button" className="btn" onClick={() => { setDeleting(f.name); }} aria-label={t('files.deleteName', { name: f.name })}>
                          {t('files.delete')}
                        </button>
                      )}
                    </>
                  )}
                </td>
              </tr>
            ))}
            {!busy && listing && entries.length === 0 && (
              <tr>
                <td colSpan={5} className="d">
                  {t('files.empty')}
                </td>
              </tr>
            )}
          </tbody>
        </table>
        {listing?.truncated && <p className="f pad">{t('files.truncated')}</p>}
      </div>
      <div className="files-foot">
        <span className="f">{t(may.upload ? (may.download ? 'files.mayBoth' : 'files.mayUpload') : 'files.mayDownload')}</span>
        {transfers.length > 0 && (
          <ul className="files-xfers" aria-label={t('files.transfers')}>
            {transfers.map((x) => (
              <li key={x.key} className={x.state === 'error' ? 'bad' : x.state === 'ok' ? 'go' : ''}>
                {x.way === 'up' ? '↑' : '↓'} {x.name}{' '}
                <span className="d">
                  {x.state === 'error' && x.error
                    ? t(x.error)
                    : x.state === 'ok'
                      ? t('files.done')
                      : x.total > 0
                        ? `${String(Math.floor((x.done / x.total) * 100))} %`
                        : '…'}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
