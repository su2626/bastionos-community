// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useEffect, useId, useRef, useState, useSyncExternalStore, type CSSProperties, type DragEvent } from 'react';
import { downloadFile } from '../lib/download';
import { downloadAsBlob, downloadTo, removeAll, upload } from '../lib/fileJobs';
import { FileOpError, freeName, join, parentOf, validName, type FileChannel, type FileEntry, type Listing } from '../lib/files';
import { useT } from '../lib/i18n';
import { canOpenFolder, chosen, dropped, LocalFolder, LocalTray, openFolder, type LocalFiles } from '../lib/localFiles';
import type { Key } from '../lib/messages';
import { stateLine } from '../lib/termstate';
import { FILE_ERRORS, TransferQueue } from '../lib/transferQueue';
import { useFileSession, type FileSession } from '../lib/useFileSession';
import { useFileTree, type FileRow, type FileTree } from '../lib/useFileTree';
import { Combo } from './Combo';
import { Divider } from './Divider';
import { ConflictDialog, DeleteDialog, type Choice, type Conflict } from './FileDialogs';
import { FilePane } from './FilePane';
import { Icon, IconBtn } from './Icon';
import { TabMenu } from './TabMenu';
import { TransferDock } from './TransferDock';
import type { TermState } from './WebTerminal';
import { Watermark } from './Watermark';

function errorKey(e: unknown): Key {
  return FILE_ERRORS[e instanceof FileOpError ? e.code : 'failed'];
}

/** The folder of this computer the user opened last: the next file browser starts in it. The page forgets it when it is closed. */
let lastFolder: LocalFolder | null = null;

type Side = 'local' | 'server';

/** An account on an asset whose files may be opened. */
export interface FileTarget {
  account: string;
  asset: string;
}

/** This computer, among what the left side may show; no target is named so. */
const HERE = '-';
const nameOf = (x: FileTarget) => `${x.account}@${x.asset}`;

/** A side that shows the files of an asset. */
interface Place {
  side: Side;
  tree: FileTree;
  session: FileSession;
  target: FileTarget;
  list: (p: string) => Promise<Listing>;
}

const NONE: readonly FileTarget[] = [];

/** Something to transfer, named as it will be at the other end. */
interface Item {
  path: string;
  entry: FileEntry;
}

/**
 * Files on account@asset through the SSH gateway (EP-SSH-03), as an SFTP
 * client: this computer on the left, the server on the right, the
 * transfers below. The left may show another of peers instead: files then
 * go from one asset to the other through the gateway, never through this
 * computer. Every operation is checked and audited by the gateway,
 * as for an SFTP client; what the access policies do not allow is not
 * offered.
 */
export function FileBrowser({
  org,
  account,
  asset,
  attempt,
  peers = NONE,
  onState,
}: {
  org: string;
  account: string;
  asset: string;
  /** Changing it opens a new connection. */
  attempt: number;
  /** The other targets whose files the user may open. */
  peers?: readonly FileTarget[];
  onState: (s: TermState) => void;
}) {
  const t = useT();
  const [error, setError] = useState<Key | null>(null);
  const report = (e: unknown) => { setError(errorKey(e)); };
  const server = useFileTree(report);
  const mine = useFileTree(report);
  const { session } = useFileSession(org, { account, asset }, attempt, (s) => { void server.go((p) => s.channel.list(p), s.home); }, onState);
  // Another asset may take the place of this computer.
  const [peer, setPeer] = useState<(FileTarget & { attempt: number }) | null>(null);
  const other = useFileSession(org, peer, peer?.attempt ?? 0, (s) => { void mine.go((p) => s.channel.list(p), s.home); }, () => undefined);
  const [local, setLocal] = useState<LocalFolder | LocalTray>(lastFolder ?? LocalTray.empty);
  const [queue] = useState(() => new TransferQueue());
  const peerBusy = useSyncExternalStore(queue.subscribe, queue.peerBusy);
  const [share, setShare] = useState(0.42);
  const [menu, setMenu] = useState<{ side: Side; x: number; y: number } | null>(null);
  const [naming, setNaming] = useState<{ side: Side; path: string } | null>(null);
  const [deleting, setDeleting] = useState<{ side: Side; rows: readonly FileRow[] } | null>(null);
  const [question, setQuestion] = useState<(Conflict & { answer: (choice: Choice, all: boolean) => void }) | null>(null);
  const side = useId();
  const duo = useRef<HTMLDivElement>(null);
  const filesRef = useRef<HTMLInputElement>(null);
  const folderRef = useRef<HTMLInputElement>(null);
  const dragged = useRef<{ side: Side; rows: readonly FileRow[] } | null>(null);

  useEffect(() => () => { queue.dispose(); }, [queue]);

  // A folder opened earlier is read again.
  const startRef = useRef(() => { void mine.go((p) => local.list(p), '/', true); });
  useEffect(() => { startRef.current(); }, []);

  // What an end of transfer reads again is what is on screen then.
  const live = useRef<{ server: FileTree; mine: FileTree; left: FileChannel | LocalFolder | LocalTray | null }>({ server, mine, left: local });
  useEffect(() => {
    live.current = { server, mine, left: peer ? (other.session?.channel ?? null) : local };
  });

  if (!session) return <div className="files" />;
  const listLocal = (p: string) => local.list(p);
  const right: Place = { side: 'server', tree: server, session, target: { account, asset }, list: (p) => session.channel.list(p) };
  const far = other.session;
  /** The asset on the left, once it can be used; null for this computer. */
  const left: Place | null = peer && far && other.state.kind === 'open' ? { side: 'local', tree: mine, session: far, target: peer, list: (p) => far.channel.list(p) } : null;
  const placeOf = (side: Side) => (side === 'server' ? right : left);
  const { may } = session;
  // Each asset's own rights count: files leave one and enter the other.
  const maySend = may.upload && (!peer || (left?.session.may.download ?? false));
  const mayFetch = may.download && (!peer || (left?.session.may.upload ?? false));

  const act = async (place: Place, op: Promise<void>, folder: string) => {
    try {
      await op;
      setError(null);
    } catch (e) {
      report(e);
    }
    await place.tree.refresh(place.list, folder);
  };

  const showSide = (id: string) => {
    const next = peers.find((x) => nameOf(x) === id) ?? null;
    if (next ? peer && nameOf(peer) === id : !peer) return;
    setNaming(null);
    setError(null);
    mine.setPicked(new Set());
    setPeer(next && { ...next, attempt: 0 });
    if (!next) void mine.go(listLocal, '/');
  };
  const showLocal = (next: LocalFolder | LocalTray) => {
    setLocal(next);
    // Files added to the list on screen leave its folders open.
    if (next.kind === 'tray' && local.kind === 'tray' && mine.at !== '') void mine.refresh((p) => next.list(p));
    else void mine.go((p) => next.list(p), '/');
  };
  const pickFolder = async () => {
    try {
      const f = await openFolder(may.download);
      if (!f) return;
      lastFolder = f;
      setError(null);
      showLocal(f);
    } catch (e) {
      report(e);
    }
  };
  const addFiles = (files: readonly { path: string; file: File | null }[]) => {
    if (files.length > 0) showLocal((local.kind === 'tray' ? local : LocalTray.empty).add(files));
  };

  /** Asks what to do with each name already there; what is left goes, under the name to use. */
  const settle = async (items: readonly Item[], there: readonly FileEntry[]): Promise<{ item: Item; name: string }[]> => {
    const taken = new Map(there.map((e) => [e.name, e]));
    const out: { item: Item; name: string }[] = [];
    let same: Choice | null = null;
    for (const [i, item] of items.entries()) {
      const existing = taken.get(item.entry.name);
      let name = item.entry.name;
      if (existing) {
        let choice: Choice | null = same;
        // A file never replaces a folder, nor a folder a file: that is asked again.
        if (choice === null || (choice === 'replace' && existing.dir !== item.entry.dir)) {
          const more = items.slice(i + 1).some((x) => taken.has(x.entry.name));
          const a = await new Promise<{ choice: Choice; all: boolean }>((resolve) => {
            setQuestion({ incoming: item.entry, existing, more, answer: (c, all) => { resolve({ choice: c, all }); } });
          });
          setQuestion(null);
          choice = a.choice;
          if (a.all) same = a.choice;
        }
        if (choice === 'skip') continue;
        if (choice === 'both') name = freeName(name, new Set(taken.keys()));
      }
      taken.set(name, item.entry);
      out.push({ item, name });
    }
    return out;
  };

  /** Puts items of source, this computer or the other asset, into a folder of place. */
  const send = async (source: LocalFiles | FileChannel, items: readonly Item[], place: Place, folder: string) => {
    if (!place.session.may.upload || items.length === 0) return;
    const { channel } = place.session;
    try {
      const l = await place.list(folder);
      for (const { item, name } of await settle(items, l.entries)) {
        queue.add({
          way: place.side === 'server' ? 'up' : 'down',
          name,
          dir: item.entry.dir,
          to: place.side === 'server' ? folder : `${nameOf(place.target)}:${folder}`,
          peer: peer !== null,
          size: item.entry.dir ? 0 : item.entry.size,
          work: async (signal, progress) => {
            try {
              return await upload({ channel, signal, progress }, source, item.path, item.entry, join(folder, name));
            } finally {
              if (place.side === 'server') void live.current.server.refresh(place.list, folder);
              else if (live.current.left === channel) void live.current.mine.refresh(place.list, folder);
            }
          },
        });
      }
    } catch (e) {
      report(e);
    }
  };

  const fetchTo = async (items: readonly Item[], folder: string) => {
    if (!may.download || items.length === 0) return;
    const { channel } = session;
    if (local.kind === 'tray') {
      for (const { path, entry } of items) {
        queue.add({
          way: 'down',
          name: entry.name,
          dir: entry.dir,
          to: t('files.downloads'),
          size: entry.dir ? 0 : entry.size,
          work: async (signal, progress) => {
            const { blob, name, failed } = await downloadAsBlob({ channel, signal, progress }, path, entry);
            downloadFile(blob, name);
            return failed;
          },
        });
      }
      return;
    }
    try {
      if (!(await local.mayWrite())) throw new FileOpError('local');
      const l = await local.list(folder);
      for (const { item, name } of await settle(items, l.entries)) {
        queue.add({
          way: 'down',
          name,
          dir: item.entry.dir,
          to: folder === '/' ? local.name : `${local.name}${folder}`,
          size: item.entry.dir ? 0 : item.entry.size,
          work: async (signal, progress) => {
            try {
              return await downloadTo({ channel, signal, progress }, local, item.path, item.entry, join(folder, name));
            } finally {
              if (live.current.left === local) void live.current.mine.refresh(listLocal, folder);
            }
          },
        });
      }
    } catch (e) {
      report(e);
    }
  };
  const transfer = (side: Side, rows: readonly FileRow[], folder?: string) => {
    if (!(side === 'local' ? maySend : mayFetch)) return Promise.resolve();
    if (side === 'local') return send(left?.session.channel ?? local, rows, right, folder ?? server.at);
    return left ? send(session.channel, rows, left, folder ?? mine.at) : fetchTo(rows, folder ?? mine.at);
  };

  /** A double click or Enter: into a folder, else to the other side. A link may lead to a folder. */
  const openRow = async (side: Side, r: FileRow) => {
    const go = (p: string, quiet: boolean) => (side === 'local' ? mine : server).go(placeOf(side)?.list ?? listLocal, p, quiet);
    if (r.entry.dir) await go(r.path, false);
    else if (!r.entry.link || !(await go(r.path, true))) await transfer(side, [r]);
  };

  const named = (name: string | null) => {
    if (!naming) return;
    setNaming(null);
    if (name === null || name === '') return;
    if (!validName(name)) {
      setError('files.err.name');
      return;
    }
    const place = placeOf(naming.side);
    if (!place) {
      if (peer || local.kind !== 'folder') return;
      const make = async () => {
        if (!(await local.mayWrite())) throw new FileOpError('local');
        await local.mkdir(join(mine.at, name));
        await mine.refresh(listLocal, mine.at);
      };
      make().catch(report);
      return;
    }
    const { channel } = place.session;
    if (naming.path === '') {
      void act(place, channel.mkdir(join(place.tree.at, name)), place.tree.at);
      return;
    }
    const folder = parentOf(naming.path);
    const to = join(folder, name);
    if (to !== naming.path) void act(place, channel.rename(naming.path, to), folder);
  };

  const remove = async (side: Side, rows: readonly FileRow[]) => {
    setDeleting(null);
    const place = placeOf(side);
    if (!place) return;
    place.tree.setPicked(new Set());
    let failed: unknown;
    for (const r of rows) await removeAll(place.session.channel, r.path, r.entry.dir).catch((e: unknown) => { failed ??= e; });
    if (failed === undefined) setError(null);
    else report(failed);
    await place.tree.refresh(place.list);
  };

  const accepts = (side: Side, e: DragEvent) => {
    const d = dragged.current;
    if (d) return d.side !== side && (side === 'server' ? maySend : mayFetch);
    return (side === 'local' && peer ? (left?.session.may.upload ?? false) : may.upload) && e.dataTransfer.types.includes('Files');
  };
  const dropAt = (side: Side, e: DragEvent, folder: string) => {
    const d = dragged.current;
    dragged.current = null;
    if (d) {
      void transfer(d.side, d.rows, folder);
      return;
    }
    // Files from outside the page.
    const place = placeOf(side);
    dropped(e.dataTransfer)
      .then(async (files) => {
        if (!place) {
          if (!peer) addFiles(files);
          return;
        }
        const tray = LocalTray.empty.add(files);
        const l = await tray.list('/');
        await send(tray, l.entries.map((entry) => ({ path: join('/', entry.name), entry })), place, folder);
      })
      .catch(report);
  };
  const drag = (side: Side, e: DragEvent, rows: readonly FileRow[]) => {
    dragged.current = { side, rows };
    e.dataTransfer.effectAllowed = 'copy';
    e.dataTransfer.setData('text/plain', rows.map((r) => r.entry.name).join('\n'));
  };

  const sendLabel = peer ? t('files.copyTo', { target: nameOf(right.target) }) : t('files.send');
  const fetchLabel = peer ? t('files.copyTo', { target: nameOf(peer) }) : t('files.download');

  const items = (side: Side): { label: string; run: () => void; sep?: boolean }[] => {
    const tree = side === 'local' ? mine : server;
    const rows = tree.chosen;
    const one = rows.length === 1 ? rows[0] : undefined;
    const out: { label: string; run: () => void; sep?: boolean }[] = [];
    if (side === 'local' ? maySend : mayFetch) out.push({ label: side === 'local' ? sendLabel : fetchLabel, run: () => { void transfer(side, rows); } });
    if (one?.entry.dir) out.push({ label: t('files.open'), run: () => { void openRow(side, one); } });
    const place = placeOf(side);
    if (!place) {
      if (!peer && local.kind === 'tray')
        out.push({
          label: t('files.takeOut'),
          run: () => {
            mine.setPicked(new Set());
            showLocal(local.without(rows.map((r) => r.path)));
          },
          sep: true,
        });
      return out;
    }
    // No clipboard over plain HTTP.
    if (one && 'clipboard' in navigator) out.push({ label: t('files.copyPath'), run: () => { void navigator.clipboard.writeText(one.path).catch(() => undefined); } });
    if (place.session.may.upload) {
      if (one) out.push({ label: t('files.rename'), run: () => { setNaming({ side, path: one.path }); }, sep: true });
      out.push({ label: t('files.delete'), run: () => { setDeleting({ side, rows: [...rows] }); }, sep: !one });
    }
    return out;
  };

  const target = nameOf(right.target);
  const note = (m: FileSession['may']) => (m.upload && m.download ? undefined : t(m.upload ? 'files.mayUpload' : 'files.mayDownload'));
  /** What the pane of an asset has of its own. */
  const remote = (place: Place) => {
    const { side, tree, list } = place;
    const writes = place.session.may.upload;
    return {
      server: true,
      tools: (
        <>
          <IconBtn id="house" label={t('files.home')} onClick={() => { void tree.go(list, place.session.home); }} />
          {writes && <IconBtn id="newFolder" label={t('files.newDir')} onClick={() => { setNaming({ side, path: '' }); }} />}
          <IconBtn id="eye" className={tree.hidden ? 'on' : ''} label={t('files.hidden')} aria-pressed={tree.hidden} onClick={() => { tree.setHidden(!tree.hidden); }} />
          <IconBtn id="reload" label={t('files.refresh')} onClick={() => { void tree.refresh(list); }} />
        </>
      ),
      top: '/',
      onGo: (p: string) => {
        if (p.startsWith('/')) void tree.go(list, p.replace(/(?<=.)\/+$/, ''));
        else setError('files.err.absolute');
      },
      onToggle: (p: string, on?: boolean) => { void tree.toggle(list, p, on); },
      onDelete: writes ? () => { setDeleting({ side, rows: [...tree.chosen] }); } : undefined,
      onRename: writes ? () => { if (tree.chosen[0]) setNaming({ side, path: tree.chosen[0].path }); } : undefined,
      note: note(place.session.may),
    };
  };
  /** What both panes have. */
  const common = (side: Side) => ({
    tree: side === 'local' ? mine : server,
    onOpen: (r: FileRow) => { void openRow(side, r); },
    onMenu: (x: number, y: number) => { setMenu({ side, x, y }); },
    naming: naming?.side === side ? naming.path : null,
    onNamed: named,
  });
  const leftLabel = peer ? t('files.label', { target: nameOf(peer) }) : t('files.hereFiles');
  const here = t('files.here');
  const sides = [{ id: HERE, label: here.charAt(0).toUpperCase() + here.slice(1) }, ...peers.map((x) => ({ id: nameOf(x), label: nameOf(x) }))];
  const line = peer && !left ? stateLine(t, other.state) : null;
  const blank =
    peer && line ? (
      <>
        <p className={line.tone} role="status">{line.text}</p>
        {other.state.kind !== 'connecting' && (
          <button type="button" className="btn pri" onClick={() => { setPeer({ ...peer, attempt: peer.attempt + 1 }); }}>
            {t('term.reconnect')}
          </button>
        )}
      </>
    ) : !peer && local.kind === 'tray' && local.isEmpty ? (
      <>
        <Icon id="up" size={30} />
        {may.upload && <p>{t('files.dropHere')}</p>}
        <span className="actions">
          {canOpenFolder() && (
            <button type="button" className="btn pri" onClick={() => { void pickFolder(); }}>
              {t('files.openFolder')}
            </button>
          )}
          {may.upload && (
            <button type="button" className={`btn${canOpenFolder() ? '' : ' pri'}`} onClick={() => filesRef.current?.click()}>
              {t('files.addFiles')}
            </button>
          )}
        </span>
      </>
    ) : undefined;

  return (
    <div
      className="files"
      aria-label={t('files.label', { target })}
      role="region"
      onDragEnd={() => { dragged.current = null; }}
      // A file dropped beside the panes must not replace the page.
      onDragOver={(e) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); e.dataTransfer.dropEffect = 'none'; } }}
      onDrop={(e) => { if (e.dataTransfer.types.includes('Files')) e.preventDefault(); }}
    >
      <Watermark org={org} detail={target} />
      {error && (
        <p className="files-error bad" role="alert">
          {t(error)}
          <IconBtn id="x" size={13} className="end" label={t('common.close')} onClick={() => { setError(null); }} />
        </p>
      )}
      <div className="files-duo">
        <div className="files-sides" ref={duo} style={{ '--share': `${String(share * 100)}%` } as CSSProperties}>
          <FilePane
            label={leftLabel}
            title={
              <>
                <span className="d"><Icon id={peer ? 'assets' : 'screen'} /></span>
                {peers.length === 0 ? (
                  <b className="cap">{t('files.here')}</b>
                ) : (
                  <span className="fp-pick" title={peerBusy ? t('files.sideBusy') : undefined}>
                    <Combo id={side} label={t('files.side')} options={sides} value={peer ? nameOf(peer) : HERE} disabled={peerBusy} onPick={showSide} />
                    <Icon id="down" size={12} />
                  </span>
                )}
              </>
            }
            {...common('local')}
            onDragRows={(e, rows) => { drag('local', e, rows); }}
            accepts={(e) => accepts('local', e)}
            onDropAt={(e, folder) => { dropAt('local', e, folder); }}
            {...(left
              ? remote(left)
              : {
                  tools: !peer && (
                    <>
                      {canOpenFolder() && <IconBtn id="folder" label={t('files.openFolder')} onClick={() => { void pickFolder(); }} />}
                      {local.kind === 'folder' ? (
                        <>
                          <IconBtn id="newFolder" label={t('files.newDir')} onClick={() => { setNaming({ side: 'local', path: '' }); }} />
                          <IconBtn id="eye" className={mine.hidden ? 'on' : ''} label={t('files.hidden')} aria-pressed={mine.hidden} onClick={() => { mine.setHidden(!mine.hidden); }} />
                          <IconBtn id="reload" label={t('files.refresh')} onClick={() => { void mine.refresh(listLocal); }} />
                        </>
                      ) : (
                        may.upload && (
                          <>
                            <IconBtn id="file" label={t('files.addFiles')} onClick={() => filesRef.current?.click()} />
                            <IconBtn id="newFolder" label={t('files.addFolder')} onClick={() => folderRef.current?.click()} />
                            <IconBtn id="trash" label={t('files.clear')} disabled={local.isEmpty} onClick={() => { showLocal(LocalTray.empty); }} />
                          </>
                        )
                      )}
                    </>
                  ),
                  top: local.kind === 'folder' ? local.name : t('files.toUpload'),
                  onGo: (p: string) => { void mine.go(listLocal, p); },
                  onToggle: (p: string, on?: boolean) => { void mine.toggle(listLocal, p, on); },
                })}
            blank={blank}
          />
          <div className="files-mid">
            {maySend && <IconBtn id="toRight" className="pri" label={sendLabel} disabled={mine.chosen.length === 0} onClick={() => { void transfer('local', mine.chosen); }} />}
            {mayFetch && <IconBtn id="toLeft" className="pri" label={fetchLabel} disabled={server.chosen.length === 0} onClick={() => { void transfer('server', server.chosen); }} />}
          </div>
          <FilePane
            label={t('files.serverFiles')}
            title={
              <>
                <span className="d"><Icon id="assets" /></span>
                <b>{target}</b>
              </>
            }
            {...common('server')}
            onDragRows={(e, rows) => { drag('server', e, rows); }}
            accepts={(e) => accepts('server', e)}
            onDropAt={(e, folder) => { dropAt('server', e, folder); }}
            {...remote(right)}
          />
          <Divider axis="col" value={share} main={duo} label={t('files.divider')} onMove={(f) => { setShare(f); }} />
        </div>
      </div>
      <TransferDock queue={queue} />
      <input ref={filesRef} type="file" multiple hidden aria-label={t('files.addFiles')} onChange={(e) => { addFiles(chosen(e.target.files)); e.target.value = ''; }} />
      <input ref={folderRef} type="file" hidden aria-label={t('files.addFolder')} {...{ webkitdirectory: '' }} onChange={(e) => { addFiles(chosen(e.target.files)); e.target.value = ''; }} />
      {menu && items(menu.side).length > 0 && (
        <TabMenu label={menu.side === 'local' ? leftLabel : t('files.serverFiles')} x={menu.x} y={menu.y} items={items(menu.side)} onClose={() => { setMenu(null); }} />
      )}
      {question && <ConflictDialog key={question.incoming.name} incoming={question.incoming} existing={question.existing} more={question.more} onChoice={question.answer} />}
      {deleting && deleting.rows.length > 0 && (
        <DeleteDialog names={deleting.rows.map((r) => r.entry.name)} asset={placeOf(deleting.side)?.target.asset ?? ''} onDelete={() => { void remove(deleting.side, deleting.rows); }} onClose={() => { setDeleting(null); }} />
      )}
    </div>
  );
}
