// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { Combo } from '../components/Combo';
import { Choice } from '../components/Panel';
import { CopyButton, ErrorLine, Loading } from '../components/ui';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import { useAssets } from '../lib/inventory';
import { useUserSearch } from '../lib/orgs';
import {
  CODE,
  cleanCode,
  tabOf,
  useCreateFreeze,
  useFreezeInstallation,
  useFreezes,
  useGenerateKey,
  useInstallationFreezes,
  useInstallationSettings,
  useLiftFreeze,
  usePanicStatus,
  usePresentKey,
  useQuorum,
  useSetQuorum,
  useUnsealOpenBao,
  type Freeze,
  type OpenBaoState,
  type Progress,
  type Quorum,
  type Tab,
} from '../lib/panic';
import { useMembers } from '../lib/policies';
import { useSession } from '../lib/session';

/*
 * Panic mode (ADR-0027, ADR-0046, ADR-0047). Three tabs: the state of the
 * installation (and the full freeze), the targeted freezes of the current
 * organization, and the quorum of key holders who lift the full freeze.
 * Every action asks for a reason and a code of the authenticator app.
 */

function usePerms() {
  const { org, permissions } = useSession();
  const has = (p: string) => permissions.has(p);
  return {
    org: org?.id ?? '',
    freeze: has('panic:freeze') || has('installation:panic:freeze'),
    lift: has('panic:lift') || has('installation:organizations:write'),
    readOrg: has('panic:freeze') || has('panic:lift') || has('audit:read') || has('installation:panic:read'),
    full: has('installation:panic:freeze'),
    readAll: has('installation:panic:read'),
    configure: has('installation:panic:configure'),
    members: has('members:read') || has('installation:users:read'),
    users: has('installation:users:read'),
  };
}

/** The code of the authenticator app; optional when the user has none (triggering only). */
function CodeField({ id, value, onChange, optional }: { id: string; value: string; onChange: (v: string) => void; optional?: boolean }) {
  const t = useT();
  return (
    <>
      <label htmlFor={id} className="d">{t('panic.code')}</label>
      <input
        id={id}
        className="box code"
        inputMode="numeric"
        autoComplete="one-time-code"
        maxLength={40}
        placeholder="000000"
        required={!optional}
        value={value}
        aria-invalid={value !== '' && !CODE.test(cleanCode(value))}
        onChange={(e) => { onChange(e.target.value); }}
      />
    </>
  );
}

function ReasonField({ id, value, onChange }: { id: string; value: string; onChange: (v: string) => void }) {
  const t = useT();
  return (
    <>
      <label htmlFor={id} className="d">{t('panic.reason')}</label>
      <input id={id} className="box" required maxLength={500} value={value} onChange={(e) => { onChange(e.target.value); }} />
    </>
  );
}

/** What a targeted freeze covers, for the tables. */
function TargetOf({ f }: { f: Freeze }) {
  const t = useT();
  switch (f.scope) {
    case 'user':
      return <span>{t('panic.scope.user')} <b>{f.username ?? f.user_id}</b></span>;
    case 'asset':
      return <span>{t('panic.scope.asset')} <b>{f.asset_name ?? f.asset_id}</b></span>;
    case 'organization':
      return <span>{t('panic.scope.organization')}</span>;
    default:
      return <span>{t('panic.scope.installation')}</span>;
  }
}

function ProgressLine({ p }: { p: Progress }) {
  const t = useT();
  const fmt = useDateFormat();
  return (
    <p className="pad hi" role="status">
      {t('panic.progress', { n: String(p.presented.length), k: String(p.threshold) })}{' '}
      {p.presented.map((h) => h.username).join(', ')}
      {p.expires_at && <> · {t('panic.expires', { at: fmt.time(p.expires_at) })}</>}
    </p>
  );
}

/** A holder presents their key: to lift the full freeze, or to approve a change of the quorum. */
function PresentForm({ purpose }: { purpose: 'lift' | 'rekey' }) {
  const t = useT();
  const present = usePresentKey();
  const [key, setKey] = useState('');
  const [code, setCode] = useState('');
  const [reason, setReason] = useState('');
  const id = `present-${purpose}`;
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    present.mutate(
      { purpose, key: key.trim(), code: cleanCode(code), ...(purpose === 'lift' ? { reason: reason.trim() } : {}) },
      { onSuccess: () => { setKey(''); setCode(''); } },
    );
  };
  const done = present.data;
  return (
    <form className="pn" aria-label={t(purpose === 'lift' ? 'panic.presentLift' : 'panic.presentRekey')} onSubmit={submit} autoComplete="off">
      <div className="sec"><b>{t(purpose === 'lift' ? 'panic.presentLift' : 'panic.presentRekey')}</b></div>
      <div className="form">
        <label htmlFor={`${id}-key`} className="d">{t('panic.key')}</label>
        <input id={`${id}-key`} className="box" type="password" required maxLength={120} spellCheck={false} placeholder="BPK1-…" value={key} onChange={(e) => { setKey(e.target.value); }} />
        {purpose === 'lift' && <ReasonField id={`${id}-reason`} value={reason} onChange={setReason} />}
        <CodeField id={`${id}-code`} value={code} onChange={setCode} />
        <p className="full f">{t('panic.presentHint')}</p>
        {present.isError && <div className="full"><ErrorLine error={present.error} /></div>}
        {done && !done.done && <div className="full"><ProgressLine p={done} /></div>}
        {done?.done && <p className="full callout go" role="status">{t(purpose === 'lift' ? 'panic.lifted' : 'panic.rekeyed')}</p>}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={present.isPending || !key.trim() || !CODE.test(cleanCode(code)) || (purpose === 'lift' && !reason.trim())}>
            {t('panic.present')} ↵
          </button>
        </div>
      </div>
    </form>
  );
}

/**
 * The full freeze: what to freeze (ADR-0047), BastionOS alone or BastionOS
 * and OpenBao, a reason and the code; a second click confirms. A choice
 * that is unavailable stays in sight and says why.
 */
function FullFreezeForm({
  quorum,
  openbao,
  mayLack,
  settingsLink,
  freeze,
}: {
  quorum: Quorum | undefined;
  openbao: OpenBaoState | undefined;
  /** The control plane has no right to seal: the seal would fail. */
  mayLack: boolean;
  settingsLink: boolean;
  freeze: ReturnType<typeof useFreezeInstallation>;
}) {
  const t = useT();
  const [reason, setReason] = useState('');
  const [code, setCode] = useState('');
  const [seal, setSeal] = useState(false);
  const [confirming, setConfirming] = useState(false);
  // Why OpenBao cannot be sealed from here, if it cannot.
  const noSeal = !openbao?.configured
    ? t('panic.seal.noOpenBao')
    : openbao.sealed
      ? t('panic.seal.already')
      : !openbao.seal_allowed
        ? t('panic.seal.notAllowed')
        : mayLack
          ? t('panic.seal.noRight')
          : '';
  const fixable = openbao?.configured === true && !openbao.sealed && noSeal !== '';
  const go = () => {
    const c = cleanCode(code);
    freeze.mutate({ reason: reason.trim(), ...(c ? { code: c } : {}), openbao: seal && noSeal === '' ? 'seal' : 'keep' });
  };
  const disabled = freeze.isPending || !reason.trim();
  return (
    <form
      className="pn panic-arm"
      aria-label={t('panic.fullTitle')}
      autoComplete="off"
      onSubmit={(e: SyntheticEvent) => {
        e.preventDefault();
        if (confirming) go();
        else setConfirming(true);
      }}
    >
      <div className="sec"><b>{t('panic.fullTitle')}</b></div>
      <div className="form">
        <p className="full">{t('panic.fullHint')}</p>
        {quorum && !quorum.armed && <div className="full"><NoHolders quorum={quorum} link /></div>}
        <span className="d">{t('panic.choice')}</span>
        <div className="panic-choice" role="radiogroup" aria-label={t('panic.choice')}>
          <Choice type="radio" group="full-what" name={t('panic.choice.bastion')} info={t('panic.choice.bastionHint')} checked={!seal || noSeal !== ''} onChange={() => { setSeal(false); setConfirming(false); }} />
          <Choice
            type="radio"
            group="full-what"
            name={t('panic.choice.openbao')}
            info={t(openbao?.self_unsealing ? 'panic.choice.openbaoHintSelf' : 'panic.choice.openbaoHint')}
            checked={seal && noSeal === ''}
            disabled={noSeal !== ''}
            aria-describedby={noSeal ? 'full-noseal' : undefined}
            onChange={() => { setSeal(true); setConfirming(false); }}
          />
          {noSeal && (
            <p className="d why">
              <span id="full-noseal">{noSeal}</span>
              {fixable && settingsLink && <> <Link to="/settings?s=installation">{t('panic.seal.settings')}</Link></>}
            </p>
          )}
        </div>
        <ReasonField id="full-reason" value={reason} onChange={(v) => { setReason(v); setConfirming(false); }} />
        <CodeField id="full-code" value={code} onChange={setCode} optional />
        {freeze.isError && <div className="full"><ErrorLine error={freeze.error} /></div>}
        <div className="full actions">
          <button className="btn kill" type="submit" disabled={disabled}>{t(confirming ? 'panic.confirm' : 'panic.fullAction')}</button>
          {confirming && <button className="btn" type="button" onClick={() => { setConfirming(false); }}>{t('common.cancel')}</button>}
        </div>
      </div>
    </form>
  );
}

/** Without enough keys the console cannot lift a full freeze: said before it is needed. */
function NoHolders({ quorum, link }: { quorum: Quorum; link?: boolean }) {
  const t = useT();
  if (quorum.armed) return null;
  return (
    <p className="callout bad" role="status">
      {t(quorum.configured ? 'panic.notArmedWarning' : 'panic.noQuorum')}
      {link && <> <Link to="/panic?tab=quorum">{t('panic.toHolders')}</Link></>}
    </p>
  );
}

/**
 * OpenBao sealed (ADR-0047): its own unseal keys are entered here one at a
 * time and go straight to OpenBao; they are not the lift keys. The bundled
 * one has none: a command on each host opens it again.
 */
function OpenBaoUnseal({ openbao, frozen, statusAt }: { openbao: OpenBaoState; frozen: boolean; statusAt: number }) {
  const t = useT();
  const unseal = useUnsealOpenBao();
  const [key, setKey] = useState('');
  // The answer to a key holds only until the next status: someone else may
  // send keys, and OpenBao may be sealed again.
  const fresh = unseal.data !== undefined && unseal.submittedAt > statusAt;
  const now = fresh ? unseal.data : openbao;
  if (now.reachable === false) {
    return <p className="pad callout bad" role="status">{t('panic.openbao.unreachable')}</p>;
  }
  const title = t(now.partly_sealed ? 'panic.openbao.partlyTitle' : 'panic.openbao.title');
  if (!now.sealed && !now.partly_sealed) {
    // Said once this user's own key unsealed it, and while it stays so.
    return unseal.data?.sealed === false && !unseal.data.partly_sealed ? <p className="pad callout go" role="status">{t('panic.openbao.unsealed')}</p> : null;
  }
  if (now.self_unsealing) {
    return (
      <section className="pn" aria-label={title}>
        <div className="sec"><b>■ {title}</b></div>
        {frozen && now.partly_sealed && <p className="pad callout bad">{t('panic.openbao.partlyHint')}</p>}
        <p className="pad">{t(frozen ? 'panic.openbao.selfHintFrozen' : 'panic.openbao.selfHint')}</p>
        <p className="pad"><code>sudo bastionos unseal</code></p>
      </section>
    );
  }
  return (
    <form
      className="pn panic-arm"
      aria-label={title}
      autoComplete="off"
      onSubmit={(e: SyntheticEvent) => {
        e.preventDefault();
        unseal.mutate(key.trim(), { onSettled: () => { setKey(''); } });
      }}
    >
      <div className="sec"><b>■ {title}</b></div>
      <div className="form">
        {frozen && now.partly_sealed && <p className="full callout bad">{t('panic.openbao.partlyHint')}</p>}
        <p className="full">{t('panic.openbao.hint')}</p>
        <p className="full hi" role="status">
          {t('panic.openbao.progress', { n: String(now.progress ?? 0), k: String(now.threshold ?? 0) })}
        </p>
        <label htmlFor="openbao-key" className="d">{t('panic.openbao.key')}</label>
        <input id="openbao-key" className="box" type="password" required maxLength={512} spellCheck={false} value={key} onChange={(e) => { setKey(e.target.value); }} />
        {unseal.isError && <div className="full"><ErrorLine error={unseal.error} /></div>}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={unseal.isPending || !key.trim()}>{t('panic.openbao.send')} ↵</button>
        </div>
      </div>
    </form>
  );
}

function StateTab() {
  const t = useT();
  const fmt = useDateFormat();
  const p = usePerms();
  const status = usePanicStatus();
  const holder = status.data?.key_holder === true;
  const quorum = useQuorum(p.readAll || holder);
  const history = useInstallationFreezes(p.readAll);
  const freeze = useFreezeInstallation();
  const settings = useInstallationSettings(p.full && p.readAll);
  if (status.isPending) return <Loading />;
  if (status.isError) return <ErrorLine error={status.error} />;
  const s = status.data;
  return (
    <>
      {s.frozen ? (
        <section className="pn panic-state frozen" aria-label={t('panic.state')}>
          <div className="sec"><b>■ {t('panic.frozenTitle')}</b></div>
          <div className="kv">
            <span>{t('panic.since')}</span>
            <span>{s.frozen_at ? fmt.stamp(s.frozen_at) : '—'}</span>
            {s.freeze && (
              <>
                <span>{t('panic.by')}</span>
                <span>{s.freeze.created_by_username ?? t('panic.breakGlass')}</span>
                <span>{t('panic.reason')}</span>
                <span>{s.freeze.reason}</span>
              </>
            )}
            {s.openbao?.configured && s.openbao.reachable !== false && (
              <>
                <span>OpenBao</span>
                <span>{t(s.openbao.sealed ? 'panic.openbao.sealed' : s.openbao.partly_sealed ? 'panic.openbao.partly' : 'panic.openbao.open')}</span>
              </>
            )}
          </div>
          <p className="pad">{t('panic.frozenHint')}</p>
          {freeze.data?.openbao === 'seal_failed' && (
            <p className="pad callout bad" role="alert">{t('panic.seal.failed', { error: freeze.data.openbao_error ?? '' })}</p>
          )}
          {quorum.data?.lift && <ProgressLine p={quorum.data.lift} />}
        </section>
      ) : (
        <p className="panic-ok go" role="status">● {t('panic.running')}</p>
      )}
      {s.openbao?.configured && <OpenBaoUnseal openbao={s.openbao} frozen={s.frozen} statusAt={status.dataUpdatedAt} />}
      {s.frozen && holder && <PresentForm purpose="lift" />}
      {s.frozen && !holder && <p className="pad f">{t('panic.notHolder')}</p>}
      {!s.frozen && p.readOrg && (
        <section className="pn" aria-label={t('panic.targetedOne')}>
          <div className="sec"><b>{t('panic.targetedOne')}</b></div>
          <p className="panic-hint">{t('panic.targetedHint')}</p>
          <p className="actions">
            <Link className="btn" to={p.freeze ? '/panic?tab=targeted&new=1' : '/panic?tab=targeted'}>{t(p.freeze ? 'panic.newFreeze' : 'panic.targeted')}</Link>
          </p>
        </section>
      )}
      {!s.frozen && p.full && (
        <FullFreezeForm quorum={quorum.data} openbao={s.openbao} mayLack={settings.data?.openbao_seal_permitted === false} settingsLink={p.readAll} freeze={freeze} />
      )}
      {p.readAll && (
        <section className="pn" aria-label={t('panic.history')}>
          <div className="sec"><b>{t('panic.history')}</b></div>
          {history.isError && <ErrorLine error={history.error} />}
          <div className="wrap">
            <table aria-label={t('panic.history')}>
              <thead>
                <tr>
                  <th>{t('panic.since')}</th>
                  <th>{t('panic.by')}</th>
                  <th>{t('panic.reason')}</th>
                  <th>{t('panic.liftedAt')}</th>
                  <th>{t('panic.liftMethod')}</th>
                </tr>
              </thead>
              <tbody>
                {(history.data?.items ?? []).length === 0 && <tr><td colSpan={5} className="empty">{t('panic.noHistory')}</td></tr>}
                {(history.data?.items ?? []).map((f) => (
                  <tr key={f.id}>
                    <td>{fmt.stamp(f.created_at)}</td>
                    <td>{f.created_by_username ?? t('panic.breakGlass')}</td>
                    <td>{f.reason}</td>
                    <td>{f.lifted_at ? fmt.stamp(f.lifted_at) : <b className="bad">{t('panic.active')}</b>}</td>
                    <td>{f.lift_method ? t(`panic.method.${f.lift_method}`) : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}

/** Freezes the organization, one of its members, or one of its assets. */
function FreezeForm({ org, members, onDone }: { org: string; members: boolean; onDone: () => void }) {
  const t = useT();
  const create = useCreateFreeze(org);
  const [scope, setScope] = useState<'organization' | 'user' | 'asset'>(members ? 'user' : 'asset');
  const [user, setUser] = useState('');
  // The picked asset stays listed when the search moves on, so the target
  // of the freeze stays visible until it is sent.
  const [asset, setAsset] = useState<{ id: string; label: string } | undefined>();
  const [assetText, setAssetText] = useState('');
  const [reason, setReason] = useState('');
  const [code, setCode] = useState('');
  const memberList = useMembers(org, members && scope === 'user');
  const q = useDebounced(assetText.trim(), 250);
  const assets = useAssets(org, q ? { q } : {}, 30);
  const userOptions = (memberList.data?.items ?? []).map((u) => ({ id: u.id, label: u.display_name !== u.username ? `${u.username} · ${u.display_name}` : u.username }));
  const found = (assets.data?.items ?? []).map((a) => ({ id: a.id, label: `${a.name} · ${a.address}` }));
  const assetOptions = asset && !found.some((o) => o.id === asset.id) ? [asset, ...found] : found;
  const target = scope === 'organization' || (scope === 'user' && user !== '') || (scope === 'asset' && asset !== undefined);
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const c = cleanCode(code);
    create.mutate(
      {
        scope,
        reason: reason.trim(),
        ...(scope === 'user' ? { user_id: user } : {}),
        ...(scope === 'asset' && asset ? { asset_id: asset.id } : {}),
        ...(c ? { code: c } : {}),
      },
      { onSuccess: onDone },
    );
  };
  return (
    <form className="pn panic-arm" aria-label={t('panic.newFreeze')} onSubmit={submit} autoComplete="off">
      <div className="sec"><b>{t('panic.newFreeze')}</b></div>
      <div className="form">
        <span className="d">{t('panic.scope')}</span>
        <span className="tabs" role="group" aria-label={t('panic.scope')}>
          {(members ? (['user', 'asset', 'organization'] as const) : (['asset', 'organization'] as const)).map((s) => (
            <button key={s} type="button" className={`tab${scope === s ? ' on' : ''}`} aria-pressed={scope === s} onClick={() => { setScope(s); }}>
              {t(`panic.scope.${s}`)}
            </button>
          ))}
        </span>
        {scope === 'user' && (
          <>
            <label htmlFor="fz-user" className="d">{t('panic.scope.user')}</label>
            <Combo id="fz-user" label={t('panic.scope.user')} options={userOptions} value={user} placeholder={t('panic.findUser')} onPick={setUser} />
          </>
        )}
        {scope === 'asset' && (
          <>
            <label htmlFor="fz-asset" className="d">{t('panic.scope.asset')}</label>
            <Combo
              id="fz-asset"
              label={t('panic.scope.asset')}
              options={assetOptions}
              value={asset?.id ?? ''}
              placeholder={t('panic.findAsset')}
              onPick={(id) => { setAsset(assetOptions.find((o) => o.id === id)); }}
              onSearch={setAssetText}
              truncated={Boolean(assets.data?.next_cursor)}
            />
          </>
        )}
        {scope === 'organization' && <p className="full callout bad">{t('panic.orgWarning')}</p>}
        <ReasonField id="fz-reason" value={reason} onChange={setReason} />
        <CodeField id="fz-code" value={code} onChange={setCode} optional />
        <p className="full f">{t('panic.freezeHint')}</p>
        {create.isError && <div className="full"><ErrorLine error={create.error} /></div>}
        <div className="full actions">
          <button className="btn kill" type="submit" disabled={create.isPending || !target || !reason.trim()}>{t('panic.freezeAction')}</button>
          <button className="btn" type="button" onClick={onDone}>{t('common.cancel')}</button>
        </div>
      </div>
    </form>
  );
}

function LiftForm({ org, freeze, onDone }: { org: string; freeze: Freeze; onDone: () => void }) {
  const t = useT();
  const lift = useLiftFreeze(org);
  const [reason, setReason] = useState('');
  const [code, setCode] = useState('');
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    lift.mutate({ id: freeze.id, body: { reason: reason.trim(), code: cleanCode(code) } }, { onSuccess: onDone });
  };
  return (
    <form className="form" aria-label={t('panic.liftTitle')} onSubmit={submit} autoComplete="off">
      <ReasonField id={`lift-${freeze.id}-reason`} value={reason} onChange={setReason} />
      <CodeField id={`lift-${freeze.id}-code`} value={code} onChange={setCode} />
      {lift.isError && <div className="full"><ErrorLine error={lift.error} /></div>}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={lift.isPending || !reason.trim() || !CODE.test(cleanCode(code))}>{t('panic.liftAction')} ↵</button>
        <button className="btn" type="button" onClick={onDone}>{t('common.cancel')}</button>
      </div>
    </form>
  );
}

function TargetedTab() {
  const t = useT();
  const fmt = useDateFormat();
  const p = usePerms();
  const [params] = useSearchParams();
  const [creating, setCreating] = useState(p.freeze && params.get('new') === '1');
  const [lifting, setLifting] = useState('');
  const freezes = useFreezes(p.org, p.readOrg);
  const items = freezes.data?.items ?? [];
  return (
    <>
      {p.freeze && !creating && (
        <p className="actions pad">
          <button className="btn kill" type="button" onClick={() => { setCreating(true); }}>{t('panic.newFreeze')}</button>
        </p>
      )}
      {creating && <FreezeForm org={p.org} members={p.members} onDone={() => { setCreating(false); }} />}
      {freezes.isError && <ErrorLine error={freezes.error} />}
      {freezes.isPending ? (
        <Loading />
      ) : (
        <div className="wrap">
          <table aria-label={t('panic.targeted')}>
            <thead>
              <tr>
                <th>{t('panic.target')}</th>
                <th>{t('panic.reason')}</th>
                <th>{t('panic.by')}</th>
                <th>{t('panic.since')}</th>
                <th>{t('panic.status')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && <tr><td colSpan={5} className="empty">{t('panic.noFreeze')}</td></tr>}
              {items.map((f) => (
                <FreezeRow key={f.id} f={f} canLift={p.lift} lifting={lifting === f.id} onLift={setLifting} org={p.org} fmt={fmt} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

function FreezeRow({
  f,
  canLift,
  lifting,
  onLift,
  org,
  fmt,
}: {
  f: Freeze;
  canLift: boolean;
  lifting: boolean;
  onLift: (id: string) => void;
  org: string;
  fmt: ReturnType<typeof useDateFormat>;
}) {
  const t = useT();
  return (
    <>
      <tr className={f.lifted_at ? undefined : 'panic-active'}>
        <td><TargetOf f={f} /></td>
        <td>{f.reason}</td>
        <td>{f.created_by_username ?? t('panic.breakGlass')}</td>
        <td>{fmt.stamp(f.created_at)}</td>
        <td>
          {f.lifted_at ? (
            <span className="f" title={f.lift_reason}>{t('panic.liftedBy', { who: f.lifted_by_username ?? '—', at: fmt.dateTime(f.lifted_at) })}</span>
          ) : (
            <span className="actions">
              <b className="bad">■ {t('panic.active')}</b>
              {canLift && !lifting && <button type="button" className="btn" onClick={() => { onLift(f.id); }}>{t('panic.liftAction')}</button>}
            </span>
          )}
        </td>
      </tr>
      {lifting && (
        <tr>
          <td colSpan={5}>
            <LiftForm org={org} freeze={f} onDone={() => { onLift(''); }} />
          </td>
        </tr>
      )}
    </>
  );
}

/** Generates the caller's key, shown once. */
function MyKey({ quorum }: { quorum: Quorum }) {
  const t = useT();
  const { session } = useSession();
  const gen = useGenerateKey();
  const [code, setCode] = useState('');
  const me = quorum.holders.find((h) => h.user_id === session.user.id);
  if (!me) return null;
  if (gen.data) {
    return (
      <section className="pn panic-key" aria-label={t('panic.myKey')}>
        <div className="sec"><b>{t('panic.myKey')}</b></div>
        <p className="pad callout bad">{t('panic.keyOnce')}</p>
        <p className="pad"><code className="panic-key-text">{gen.data.key}</code></p>
        <p className="pad actions"><CopyButton text={gen.data.key} label={t('panic.copyKey')} /></p>
      </section>
    );
  }
  if (me.has_key) return <p className="pad go">✓ {t('panic.keyDone')}</p>;
  return (
    <form
      className="pn"
      aria-label={t('panic.myKey')}
      autoComplete="off"
      onSubmit={(e) => {
        e.preventDefault();
        gen.mutate(cleanCode(code));
      }}
    >
      <div className="sec"><b>{t('panic.myKey')}</b></div>
      <div className="form">
        <p className="full">{t('panic.keyHint')}</p>
        <CodeField id="key-code" value={code} onChange={setCode} />
        {gen.isError && <div className="full"><ErrorLine error={gen.error} /></div>}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={gen.isPending || !CODE.test(cleanCode(code))}>{t('panic.generate')} ↵</button>
        </div>
      </div>
    </form>
  );
}

/** Chooses the holders and the threshold. */
function QuorumForm({ quorum, onDone }: { quorum: Quorum; onDone: () => void }) {
  const t = useT();
  const set = useSetQuorum();
  const [holders, setHolders] = useState(() => quorum.holders.map((h) => ({ id: h.user_id, label: h.username })));
  const [threshold, setThreshold] = useState(quorum.threshold ?? 2);
  const [code, setCode] = useState('');
  const [text, setText] = useState('');
  const q = useDebounced(text.trim(), 250);
  const found = useUserSearch(q);
  const chosen = new Set(holders.map((h) => h.id));
  const options = (found.data?.items ?? []).filter((u) => !chosen.has(u.id)).map((u) => ({ id: u.id, label: u.display_name !== u.username ? `${u.username} · ${u.display_name}` : u.username }));
  const n = holders.length;
  const ok = n >= 2 && n <= 10 && threshold >= 2 && threshold <= n && CODE.test(cleanCode(code));
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    set.mutate({ holder_ids: holders.map((h) => h.id), threshold, code: cleanCode(code) }, { onSuccess: onDone });
  };
  return (
    <form className="pn" aria-label={t('panic.configure')} onSubmit={submit} autoComplete="off">
      <div className="sec"><b>{t('panic.configure')}</b></div>
      <div className="form">
        <p className="full">{quorum.armed ? t('panic.configureArmed') : t('panic.configureHint')}</p>
        <span className="d">{t('panic.holders')}</span>
        <div className="picks">
          {holders.map((h) => (
            <button key={h.id} type="button" className="tag pick" aria-label={t('policies.remove', { item: h.label })} onClick={() => { setHolders(holders.filter((x) => x.id !== h.id)); }}>
              {h.label} ×
            </button>
          ))}
          <Combo
            id="q-holder"
            label={t('panic.addHolder')}
            placeholder={t('panic.findUser')}
            options={options}
            disabled={n >= 10}
            onPick={(id) => {
              const o = options.find((x) => x.id === id);
              if (o) setHolders([...holders, o]);
            }}
            onSearch={setText}
            truncated={Boolean(found.data?.next_cursor)}
          />
        </div>
        <label htmlFor="q-threshold" className="d">{t('panic.threshold')}</label>
        <span>
          <input
            id="q-threshold"
            className="box num"
            type="number"
            min={2}
            max={Math.max(2, n)}
            value={threshold}
            onChange={(e) => { setThreshold(Number(e.target.value)); }}
          />{' '}
          <span className="f">{t('panic.ofN', { n: String(n) })}</span>
        </span>
        <CodeField id="q-code" value={code} onChange={setCode} />
        <p className="full f">{t('panic.holdersHint')}</p>
        {set.isError && <div className="full"><ErrorLine error={set.error} /></div>}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={set.isPending || !ok}>{quorum.armed ? t('panic.propose') : t('common.save')} ↵</button>
          <button className="btn" type="button" onClick={onDone}>{t('common.cancel')}</button>
        </div>
      </div>
    </form>
  );
}

function QuorumTab() {
  const t = useT();
  const fmt = useDateFormat();
  const p = usePerms();
  const status = usePanicStatus();
  const holder = status.data?.key_holder === true;
  const quorum = useQuorum(p.readAll || holder);
  const [editing, setEditing] = useState(false);
  if (!p.readAll && !holder) return <p className="pad f">{t('panic.notHolder')}</p>;
  if (quorum.isPending) return <Loading />;
  if (quorum.isError) return <ErrorLine error={quorum.error} />;
  const q = quorum.data;
  const frozen = status.data?.frozen === true;
  return (
    <>
      <section className="pn" aria-label={t('panic.quorum')}>
        <div className="sec">
          <b>{t('panic.quorum')}</b>
          {p.configure && !frozen && !editing && (
            <span className="r actions">
              <button type="button" className="btn" onClick={() => { setEditing(true); }}>{q.configured ? t('panic.change') : t('panic.setUp')}</button>
            </span>
          )}
        </div>
        {!q.configured ? (
          <NoHolders quorum={q} />
        ) : (
          <>
            <div className="kv">
              <span>{t('panic.threshold')}</span>
              <span><b>{t('panic.kOfN', { k: String(q.threshold ?? 0), n: String(q.holders.length) })}</b></span>
              <span>{t('panic.armed')}</span>
              <span>{q.armed ? <b className="go">● {t('panic.armedYes')}</b> : <b className="bad">○ {t('panic.armedNo')}</b>}</span>
              <span>{t('panic.generation')}</span>
              <span>{q.generation} · {q.configured_at ? fmt.dateTime(q.configured_at) : ''}</span>
            </div>
            <div className="wrap">
              <table aria-label={t('panic.holders')}>
                <thead>
                  <tr>
                    <th>{t('panic.holder')}</th>
                    <th>{t('panic.keyState')}</th>
                  </tr>
                </thead>
                <tbody>
                  {q.holders.map((h) => (
                    <tr key={h.user_id}>
                      <td>{h.username}{h.display_name && h.display_name !== h.username ? <span className="f"> · {h.display_name}</span> : null}</td>
                      <td>{h.has_key ? <span className="go">✓ {h.key_created_at ? fmt.dateTime(h.key_created_at) : ''}</span> : <span className="bad">{t('panic.noKey')}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
        {q.proposal && (
          <div className="pad">
            <p className="hi">
              {t('panic.proposal', { k: String(q.proposal.threshold), n: String(q.proposal.holders.length), at: fmt.dateTime(q.proposal.proposed_at) })}{' '}
              {q.proposal.holders.map((h) => h.username).join(', ')}
            </p>
            {q.proposal.progress && <ProgressLine p={q.proposal.progress} />}
          </div>
        )}
      </section>
      {editing && <QuorumForm quorum={q} onDone={() => { setEditing(false); }} />}
      {/* A new generation voids the key shown: start again from its form. */}
      {holder && !frozen && <MyKey key={q.generation ?? 0} quorum={q} />}
      {holder && q.proposal && <PresentForm purpose="rekey" />}
    </>
  );
}

export function PanicPage() {
  const t = useT();
  const p = usePerms();
  const status = usePanicStatus();
  const holder = status.data?.key_holder === true;
  const [params, setParams] = useSearchParams();
  const tabs: Tab[] = ['state', ...(p.readOrg ? (['targeted'] as const) : []), ...(p.readAll || holder ? (['quorum'] as const) : [])];
  const wanted = tabOf(params.get('tab'));
  const tab = tabs.includes(wanted) ? wanted : 'state';
  return (
    <>
      <div className="head">
        <h1>{t('panic.title')}</h1>
        <span className="d">{t('panic.subtitle')}</span>
      </div>
      <div className="filter">
        <span className="tabs" role="group" aria-label={t('panic.title')}>
          {tabs.map((x) => (
            <button key={x} type="button" className={`tab${tab === x ? ' on' : ''}`} aria-pressed={tab === x} onClick={() => { setParams(x === 'state' ? {} : { tab: x }, { replace: true }); }}>
              {t(`panic.tab.${x}`)}
            </button>
          ))}
        </span>
      </div>
      {tab === 'state' && <StateTab />}
      {/* Another organization starts from an empty form: nothing prepared for one is sent to the other. */}
      {tab === 'targeted' && <TargetedTab key={p.org} />}
      {tab === 'quorum' && <QuorumTab />}
    </>
  );
}
