// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useId, useState, type SyntheticEvent } from 'react';
import { CopyButton, DeleteButton, ErrorLine, Loading } from '../components/ui';
import { downloadFile } from '../lib/download';
import { useDateFormat, useT } from '../lib/i18n';
import { useSession } from '../lib/session';
import {
  NoKeyGeneration,
  generateKeyPair,
  keyFileName,
  menuCommand,
  useAddSshKey,
  useDeleteSshKey,
  useSshKeys,
  type SshKeyList,
} from '../lib/sshKeys';

/*
 * SSH keys (ADR-0161): the keys with which the user signs in to the SSH
 * gateway from a terminal, made by the browser or pasted.
 */

const MAX_KEYS = 20;

function saveKey(file: string, privateKey: string) {
  downloadFile(new Blob([privateKey], { type: 'application/octet-stream' }), file);
}

/** Where the page tells the user to put the file: every OpenSSH client, Windows included, reads ~ there. */
function stored(file: string): string {
  return `~/.ssh/${file}`;
}

/** A command, with its copy button. */
function Command({ label, text }: { label: string; text: string }) {
  const t = useT();
  return (
    <div className="db-row">
      <span className="d">{label}</span>
      <code className="wrap-any">{text}</code>
      <CopyButton text={text} label={t('db.copyOf', { what: label })} />
    </div>
  );
}

interface Made {
  file: string;
  privateKey: string;
}

/** What to do with a key just made: its file, kept nowhere else, and how to use it. */
function Created({ made, connect, onDone }: { made: Made; connect: string; onDone: () => void }) {
  const t = useT();
  return (
    <section className="db-issued" aria-label={t('sshkeys.created')}>
      <p className="callout" role="status">
        {t('sshkeys.once', { file: made.file })}
      </p>
      <div className="kv db-kv">
        <Command label={t('sshkeys.protect')} text={`chmod 600 ${stored(made.file)}`} />
        <Command label={t('sshkeys.connect')} text={connect} />
      </div>
      <div className="actions">
        <button
          type="button"
          className="btn"
          onClick={() => {
            saveKey(made.file, made.privateKey);
          }}
        >
          {t('sshkeys.downloadAgain')}
        </button>
        <button type="button" className="btn pri" onClick={onDone}>
          {t('sshkeys.done')}
        </button>
      </div>
    </section>
  );
}

/** The form that makes or takes a key. */
function AddForm({ onMade }: { onMade: (m: Made) => void }) {
  const t = useT();
  const add = useAddSshKey();
  const [mode, setMode] = useState<'generate' | 'paste'>('generate');
  const [name, setName] = useState('');
  const [pasted, setPasted] = useState('');
  const [making, setMaking] = useState(false);
  const [unsupported, setUnsupported] = useState(false);
  const id = useId();
  const busy = making || add.isPending;
  const ready = mode === 'generate' ? name.trim() !== '' : pasted.trim() !== '';

  const generate = async () => {
    setMaking(true);
    setUnsupported(false);
    try {
      const pair = await generateKeyPair(name.trim());
      // Handed over only once the server knows the public key.
      await add.mutateAsync({ name: name.trim(), public_key: pair.publicKey });
      const file = keyFileName(name.trim());
      saveKey(file, pair.privateKey);
      onMade({ file, privateKey: pair.privateKey });
    } catch (e) {
      // The server's refusals are shown by add.
      if (e instanceof NoKeyGeneration) setUnsupported(true);
    } finally {
      setMaking(false);
    }
  };
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!ready || busy) return;
    if (mode === 'generate') {
      void generate();
      return;
    }
    add.mutate(
      { public_key: pasted.trim(), ...(name.trim() ? { name: name.trim() } : {}) },
      {
        onSuccess: () => {
          setName('');
          setPasted('');
        },
      },
    );
  };
  return (
    <form aria-label={t('sshkeys.new')} onSubmit={submit} autoComplete="off">
      <div className="sec">
        <b>{t('sshkeys.new')}</b>
      </div>
      <div className="form">
        <span className="d">{t('sshkeys.how')}</span>
        <span className="tabs" role="radiogroup" aria-label={t('sshkeys.how')}>
          {(['generate', 'paste'] as const).map((m) => (
            <button
              key={m}
              type="button"
              role="radio"
              aria-checked={mode === m}
              className={`tab${mode === m ? ' on' : ''}`}
              onClick={() => {
                setMode(m);
                setUnsupported(false);
                add.reset();
              }}
            >
              {t(`sshkeys.${m}`)}
            </button>
          ))}
        </span>
        <label htmlFor={`${id}-name`} className="d">
          {t('sshkeys.name')}
        </label>
        <input
          id={`${id}-name`}
          className="box"
          required={mode === 'generate'}
          maxLength={64}
          placeholder={t('sshkeys.namePlaceholder')}
          value={name}
          onChange={(e) => {
            setName(e.target.value);
          }}
        />
        {mode === 'paste' && (
          <>
            <label htmlFor={`${id}-key`} className="d">
              {t('sshkeys.public')}
            </label>
            <textarea
              id={`${id}-key`}
              className="box"
              rows={3}
              required
              maxLength={8192}
              spellCheck={false}
              placeholder="ssh-ed25519 AAAA…"
              value={pasted}
              onChange={(e) => {
                setPasted(e.target.value);
              }}
            />
          </>
        )}
      </div>
      {unsupported && (
        <p role="alert" className="callout bad">
          {t('sshkeys.unsupported')}
        </p>
      )}
      {add.isError && <ErrorLine error={add.error} />}
      <div className="actions">
        <button type="submit" className="btn pri" disabled={busy || !ready}>
          {t(mode === 'generate' ? 'sshkeys.generateGo' : 'sshkeys.pasteGo')}
        </button>
      </div>
    </form>
  );
}

function KeyList({ items }: { items: SshKeyList['items'] }) {
  const t = useT();
  const fmt = useDateFormat();
  const remove = useDeleteSshKey();
  if (items.length === 0) return <p className="d">{t('sshkeys.none')}</p>;
  return (
    <>
      <ul className="key-list" aria-label={t('sshkeys.title')}>
        {items.map((k) => (
          <li key={k.id} className="set">
            <span>{k.name}</span>
            <span className="d">
              <code className="wrap-any">{k.fingerprint}</code>
              <br />
              {t('sshkeys.added', { at: fmt.dateTime(k.created_at) })} ·{' '}
              {k.last_used_at ? t('sshkeys.used', { at: fmt.dateTime(k.last_used_at), from: k.last_used_address ?? '' }) : t('sshkeys.never')}
            </span>
            <DeleteButton
              label={t('sshkeys.remove')}
              confirm={t('sshkeys.removeConfirm', { name: k.name })}
              busy={remove.isPending}
              onDelete={() => {
                remove.mutate(k.id);
              }}
            />
          </li>
        ))}
      </ul>
      {remove.isError && <ErrorLine error={remove.error} />}
    </>
  );
}

/** Settings › SSH keys. */
export function SshKeysSection() {
  const t = useT();
  const { session } = useSession();
  const keys = useSshKeys();
  const [made, setMade] = useState<Made | null>(null);
  if (keys.isPending) return <Loading />;
  if (keys.isError) return <ErrorLine error={keys.error} />;
  const { items, ssh_gateway } = keys.data;
  const command = (file?: string) => menuCommand(session.user.username, ssh_gateway, window.location.hostname, file);
  return (
    <div className="api-tokens">
      <div>
        <div className="sec">
          <b>{t('sshkeys.title')}</b> {t('sshkeys.count', { n: String(items.length), max: String(MAX_KEYS) })}
          <details className="info-tip">
            <summary aria-label={t('sshkeys.about')}>?</summary>
            <p className="f">{t('sshkeys.intro')}</p>
          </details>
        </div>
        <KeyList items={items} />
      </div>
      {made ? (
        <Created
          made={made}
          connect={command(stored(made.file))}
          onDone={() => {
            setMade(null);
          }}
        />
      ) : (
        <>
          {items.length > 0 && (
            <div className="kv db-kv">
              <Command label={t('sshkeys.connect')} text={command()} />
            </div>
          )}
          {items.length < MAX_KEYS && <AddForm onMade={setMade} />}
        </>
      )}
    </div>
  );
}
