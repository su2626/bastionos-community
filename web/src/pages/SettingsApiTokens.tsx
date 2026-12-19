// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useId, useState, type SyntheticEvent } from 'react';
import { CopyButton, DeleteButton, ErrorLine, Loading } from '../components/ui';
import {
  LIFETIMES,
  curlExample,
  expiryIn,
  useAllApiTokens,
  useApiTokenPresets,
  useCreateApiToken,
  useMyApiTokens,
  useRevokeApiToken,
  type ApiToken,
  type ApiTokenCreated,
} from '../lib/apiTokens';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';

/*
 * API tokens (EP-IAM-07, ADR-0141): each user makes tokens for their
 * scripts and tools, with all of their rights or a ready-made part of them
 * for a precise task; those who see the users also see, and may revoke,
 * every token of the installation.
 */

function usePermName() {
  const t = useT();
  return (p: string) => {
    const k = `perm.${p}` as Key;
    const s = t(k);
    return s === k ? p : s;
  };
}

function usePresetHint() {
  const t = useT();
  return (preset: string) => {
    const k = `apitokens.hint.${preset}` as Key;
    const s = t(k);
    return s === k ? '' : s;
  };
}

function usePresetName() {
  const t = useT();
  return (preset: string) => {
    const k = `apitokens.preset.${preset}` as Key;
    const s = t(k);
    return s === k ? preset : s;
  };
}

/** The token, shown once, with a call that uses it. */
function Created({ created, onDone }: { created: ApiTokenCreated; onDone: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const curl = curlExample(window.location.origin, created.secret);
  return (
    <section className="db-issued" aria-label={t('apitokens.created')}>
      <p className="callout" role="status">
        {t('apitokens.once', { time: fmt.dateTime(created.token.expires_at) })}
      </p>
      <div className="kv db-kv">
        <div className="db-row secret">
          <span className="d">{t('apitokens.token')}</span>
          <code className="wrap-any" aria-label={t('apitokens.token')}>
            {created.secret}
          </code>
          <CopyButton text={created.secret} label={t('db.copyOf', { what: t('apitokens.token') })} />
        </div>
        <div className="db-row">
          <span className="d">curl</span>
          <code className="wrap-any">{curl}</code>
          <CopyButton text={curl} label={t('db.copyOf', { what: 'curl' })} />
        </div>
      </div>
      <div className="actions">
        <button type="button" className="btn" onClick={onDone}>
          {t('apitokens.copiedDone')}
        </button>
      </div>
    </section>
  );
}

/** The form that makes a token. */
function CreateForm({ onCreated }: { onCreated: (c: ApiTokenCreated) => void }) {
  const t = useT();
  const permName = usePermName();
  const presetName = usePresetName();
  const presetHint = usePresetHint();
  const { orgs } = useSession();
  const presets = useApiTokenPresets();
  const create = useCreateApiToken();
  const [name, setName] = useState('');
  const [preset, setPreset] = useState('read_only');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [org, setOrg] = useState('');
  const [days, setDays] = useState<number>(90);
  const id = useId();
  if (presets.isPending) return <Loading />;
  if (presets.isError) return <ErrorLine error={presets.error} />;
  const all = presets.data.permissions;
  const choices = ['full', ...presets.data.presets.map((p) => p.name), 'custom'];
  const permsOf = (p: string) => presets.data.presets.find((x) => x.name === p)?.permissions ?? [];
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    if (!name.trim() || (preset === 'custom' && picked.size === 0)) return;
    create.mutate(
      {
        name: name.trim(),
        preset,
        expires_at: expiryIn(days),
        ...(preset === 'custom' ? { permissions: all.filter((p) => picked.has(p)) } : {}),
        ...(org ? { org_id: org } : {}),
      },
      {
        onSuccess: (c) => {
          setName('');
          setPicked(new Set());
          onCreated(c);
        },
      },
    );
  };
  const groups: { title: Key; perms: string[] }[] = [
    { title: 'apitokens.g.org', perms: all.filter((p) => !p.startsWith('installation:')) },
    { title: 'apitokens.g.installation', perms: all.filter((p) => p.startsWith('installation:')) },
  ];
  return (
    <form className="api-token-form" aria-label={t('apitokens.new')} onSubmit={submit} autoComplete="off">
      <div className="sec">
        <b>{t('apitokens.new')}</b>
      </div>
      <div className="form">
        <label htmlFor={`${id}-name`} className="d">
          {t('apitokens.name')}
        </label>
        <input
          id={`${id}-name`}
          className="box"
          required
          maxLength={64}
          placeholder={t('apitokens.namePlaceholder')}
          value={name}
          onChange={(e) => {
            setName(e.target.value);
          }}
        />
        <span className="d">{t('apitokens.scope')}</span>
        <fieldset className="roles rights" aria-label={t('apitokens.scope')}>
          {choices.map((c) => (
            <label key={c} className="role-row">
              <input
                type="radio"
                name={`${id}-preset`}
                value={c}
                checked={preset === c}
                onChange={() => {
                  setPreset(c);
                }}
              />
              <b title={[presetHint(c), permsOf(c).filter((p) => p !== 'organization:read').map(permName).join(' · ')].filter(Boolean).join('\n') || undefined}>
                {presetName(c)}
              </b>
            </label>
          ))}
        </fieldset>
        {preset === 'custom' &&
          groups.map((g) => (
            <fieldset key={g.title} className="roles rights">
              <legend className="d">{t(g.title)}</legend>
              {g.perms.map((p) => (
                <label key={p} className="role-row">
                  <input
                    type="checkbox"
                    checked={picked.has(p)}
                    onChange={(e) => {
                      const on = e.target.checked;
                      setPicked((s) => {
                        const next = new Set(s);
                        if (on) next.add(p);
                        else next.delete(p);
                        return next;
                      });
                    }}
                  />
                  <b title={p}>{permName(p)}</b>
                </label>
              ))}
            </fieldset>
          ))}
        <label htmlFor={`${id}-org`} className="d">
          {t('apitokens.org')}
        </label>
        <select
          id={`${id}-org`}
          className="box"
          value={org}
          onChange={(e) => {
            setOrg(e.target.value);
          }}
        >
          <option value="">{t('apitokens.allOrgs')}</option>
          {orgs.map((o) => (
            <option key={o.id} value={o.id}>
              {o.display_name}
            </option>
          ))}
        </select>
        <span className="d">{t('apitokens.lifetime')}</span>
        <span className="tabs" role="radiogroup" aria-label={t('apitokens.lifetime')}>
          {LIFETIMES.map((d) => (
            <button
              key={d}
              type="button"
              role="radio"
              aria-checked={days === d}
              className={`tab${days === d ? ' on' : ''}`}
              onClick={() => {
                setDays(d);
              }}
            >
              {t('apitokens.days', { n: String(d) })}
            </button>
          ))}
        </span>
      </div>
      {create.isError && <ErrorLine error={create.error} />}
      <div className="actions">
        <button type="submit" className="btn pri" disabled={create.isPending || !name.trim() || (preset === 'custom' && picked.size === 0)}>
          {t('apitokens.create')}
        </button>
      </div>
    </form>
  );
}

/** A list of tokens, with their user when every token is shown. */
function TokenList({ items, any, canRevoke, label }: { items: ApiToken[]; any: boolean; canRevoke: boolean; label: string }) {
  const t = useT();
  const fmt = useDateFormat();
  const presetName = usePresetName();
  const { orgs } = useSession();
  const revoke = useRevokeApiToken(any);
  if (items.length === 0) return <p className="d">{t('apitokens.none')}</p>;
  return (
    <>
      <ul className="key-list api-token-list" aria-label={label}>
        {items.map((k) => (
          <li key={k.id} className="set">
            <span>
              {any && <b>{k.username} · </b>}
              {k.name} <code className="d">bos_{k.prefix}…</code>
            </span>
            <span className="d">
              {presetName(k.preset)}
              {k.org_id ? ` · ${orgs.find((o) => o.id === k.org_id)?.display_name ?? k.org_id}` : ''} ·{' '}
              {k.status === 'revoked'
                ? t('apitokens.revokedAt', { at: fmt.dateTime(k.revoked_at ?? k.expires_at) })
                : k.status === 'expired'
                  ? t('apitokens.expiredAt', { at: fmt.dateTime(k.expires_at) })
                  : t('apitokens.expires', { at: fmt.dateTime(k.expires_at) })}{' '}
              · {k.last_used_at ? t('apitokens.used', { at: fmt.dateTime(k.last_used_at), from: k.last_used_address ?? '' }) : t('apitokens.never')}
            </span>
            {canRevoke && k.status === 'active' ? (
              <DeleteButton
                label={t('apitokens.revoke')}
                confirm={t('apitokens.revokeConfirm', { name: k.name })}
                busy={revoke.isPending}
                onDelete={() => {
                  revoke.mutate(k.id);
                }}
              />
            ) : (
              <span className={k.status === 'active' ? '' : 'bad'}>{t(`apitokens.status.${k.status}` as Key)}</span>
            )}
          </li>
        ))}
      </ul>
      {revoke.isError && <ErrorLine error={revoke.error} />}
    </>
  );
}

/** Settings › API tokens. */
export function ApiTokensSection() {
  const t = useT();
  const { permissions } = useSession();
  const mine = useMyApiTokens();
  const seeAll = permissions.has('installation:users:read');
  const all = useAllApiTokens(seeAll);
  const [created, setCreated] = useState<ApiTokenCreated | null>(null);
  const items = mine.data?.items ?? [];
  const active = items.filter((k) => k.status === 'active').length;
  return (
    <div className="api-tokens">
      <div>
        <div className="sec">
          <b>{t('apitokens.title')}</b> {mine.isSuccess ? t('apitokens.count', { n: String(active) }) : ''}
          <details className="info-tip">
            <summary aria-label={t('apitokens.about')}>?</summary>
            <p className="f">{t('apitokens.intro')}</p>
          </details>
        </div>
      </div>
      {created ? (
        <Created
          created={created}
          onDone={() => {
            setCreated(null);
          }}
        />
      ) : (
        <CreateForm onCreated={setCreated} />
      )}
      <div>
        <div className="sec">
          <b>{t('apitokens.mine')}</b>
        </div>
        {mine.isPending ? <Loading /> : mine.isError ? <ErrorLine error={mine.error} /> : <TokenList items={items} any={false} canRevoke label={t('apitokens.mine')} />}
      </div>
      {seeAll && (
        <div>
          <div className="sec">
            <b>{t('apitokens.all')}</b>
          </div>
          {all.isPending ? (
            <Loading />
          ) : all.isError ? (
            <ErrorLine error={all.error} />
          ) : (
            <TokenList
              items={all.data.items}
              any
              canRevoke={permissions.has('installation:users:write')}
              label={t('apitokens.all')}
            />
          )}
        </div>
      )}
    </div>
  );
}
