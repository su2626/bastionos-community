// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState, type SyntheticEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router';
import { ProtocolPorts } from '../components/ProtocolPorts';
import { portsFor, protocolsOf, type Ports } from '../lib/ports';
import { SecretFields } from '../components/SecretFields';
import { SecretForm } from '../components/SecretForm';
import { RotationPanel } from '../components/RotationPanel';
import { ClientCAPanel } from '../components/ClientCAPanel';
import { takesCertificates } from '../lib/clientca';
import { SSHCAPanel } from '../components/SSHCAPanel';
import { offersSSH } from '../lib/sshca';
import { credentialKey, noSecret, secretBody, type SecretInput } from '../lib/secrets';
import { TagChips, TagInput } from '../components/Tags';
import { PendingDeletionBanner, RequestDeletion } from '../components/AssetDeletion';
import { DeleteButton, ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import { useMyTargets } from '../lib/targets';
import { useModules } from '../lib/accessRequests';
import {
  nodePaths,
  useAccounts,
  useAsset,
  NO_NODE,
  useNewAccount,
  useDeleteAccount,
  useNodes,
  usePlatforms,
  useUpdateAccount,
  useUpdateAsset,
  useAssetTags,
  MAX_TAGS,
  type Account,
  type Asset,
  type AssetUpdate,
} from '../lib/inventory';
import { useSession } from '../lib/session';
import { NO_ZONE, useZone } from '../lib/zones';
import { ZoneCombo } from '../components/ZoneCombo';
import { WebSettingsPanel } from '../components/WebSettingsPanel';
import { RDPCheckPanel } from '../components/RDPCheckPanel';

/** The zone an asset is reached through, with its jump host (ADR-0040). */
function ZoneLine({ org, id }: { org: string; id: string }) {
  const t = useT();
  const zone = useZone(org, id);
  if (!id) return <span className="f">{t('zones.direct')}</span>;
  if (!zone.data) return <span className="f">·</span>;
  return (
    <span>
      <Link to={`/admin/zones?z=${id}`}>{zone.data.name}</Link>{' '}
      <span className="f">
        {zone.data.connector_name
          ? t('zones.throughConnector', { name: zone.data.connector_name })
          : t('zones.through', { host: `${zone.data.jump_username ?? ''}@${zone.data.jump_asset_name ?? ''}` })}
      </span>
    </span>
  );
}

function NewAccount({ org, asset, secrets, ssh, onDone }: { org: string; asset: string; secrets: boolean; ssh: boolean; onDone: () => void }) {
  const t = useT();
  const create = useNewAccount(org);
  const [username, setUsername] = useState('');
  const [type, setType] = useState<Account['credential_type']>('password');
  const [privileged, setPrivileged] = useState(false);
  // A service account (ADR-0153) is privileged, with a password or a key.
  const [service, setService] = useState(false);
  const [secret, setSecret] = useState<SecretInput>(noSecret);
  // Set once the account exists: a retry then only stores the secret.
  const [made, setMade] = useState<string | undefined>();
  // Locked from the submit on: a retry must send the secret for the type the account was created with.
  const locked = made !== undefined || create.isPending;
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    create.mutate(
      { asset, account: { username, credential_type: type, privileged: privileged || service, ...(service ? { service_account: true } : {}) }, secret: secrets ? secretBody(type, secret) : null, existing: made, made: setMade },
      { onSuccess: onDone },
    );
  };
  return (
    <form onSubmit={submit} aria-label={t('accounts.new')} className="form" autoComplete="off">
      <label htmlFor="acc-user" className="d">
        {t('accounts.username')}
      </label>
      <input id="acc-user" className="box" required maxLength={128} autoFocus spellCheck={false} disabled={locked} value={username} onChange={(e) => { setUsername(e.target.value); }} />
      <label htmlFor="acc-type" className="d">
        {t('accounts.type')}
      </label>
      <select
        id="acc-type"
        className="box"
        disabled={locked}
        value={type}
        onChange={(e) => {
          const v = e.target.value as Account['credential_type'];
          setType(v);
          if (v === 'token') setService(false);
        }}
      >
        <option value="password">{t('accounts.password')}</option>
        <option value="ssh_key">{t('accounts.sshKey')}</option>
        <option value="token">{t('accounts.token')}</option>
        <option value="certificate">{t('accounts.certificate')}</option>
      </select>
      {secrets && <SecretFields id="acc" type={type} value={secret} onChange={setSecret} org={org} username={username} ssh={ssh} />}
      <span />
      <label className="check">
        <input type="checkbox" checked={privileged || service} disabled={locked || service} onChange={(e) => { setPrivileged(e.target.checked); }} />
        {t('accounts.privileged')}
      </label>
      {(type === 'password' || type === 'ssh_key' || type === 'certificate') && (
        <>
          <span />
          <label className="check">
            <input type="checkbox" checked={service} disabled={locked} onChange={(e) => { setService(e.target.checked); }} />
            {t('accounts.serviceAccount')}
          </label>
        </>
      )}
      {create.isError && (
        <div className="full">
          {made !== undefined && <p className="bad">{t('accounts.madeNoSecret')}</p>}
          <ErrorLine error={create.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={create.isPending}>
          {made !== undefined ? t('accounts.secretSave') : t('common.create')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/**
 * Sends the secret of one account to the vault, or destroys it. The fields
 * live only in this component: closing the form drops them.
 */
/** Changes the fields of an asset; only the changed ones are sent. */
/**
 * The tags of an asset: each one opens the asset list filtered on it; with
 * the right, removed by its × or added from the field (saved at once).
 */
/**
 * What the gateways trusted on first use (ADR-0083, ADR-0105): the SSH host
 * key, the RDP certificate and the SQL Server certificate. Another one refuses the connection until an
 * administrator forgets the trusted one, after a reinstall or a renewal.
 */
function TrustedKey({ org, asset, kind, canWrite }: { org: string; asset: Asset; kind: 'ssh' | 'rdp' | 'sqlserver' | 'web'; canWrite: boolean }) {
  const t = useT();
  const update = useUpdateAsset(org, asset.id);
  const fp = {
    ssh: asset.ssh_host_key_fingerprint,
    rdp: asset.rdp_certificate_fingerprint,
    sqlserver: asset.sqlserver_certificate_fingerprint,
    web: asset.web_certificate_fingerprint,
  }[kind];
  const forget = {
    ssh: { forget_ssh_host_key: true },
    rdp: { forget_rdp_certificate: true },
    sqlserver: { forget_sqlserver_certificate: true },
    web: { forget_web_certificate: true },
  }[kind];
  if (!fp) return <span className="f">{t('assets.trustNone')}</span>;
  return (
    <span>
      <code className="fp">{fp}</code>{' '}
      {canWrite && (
        <DeleteButton
          label={t('assets.trustForget')}
          confirm={t(kind === 'ssh' ? 'assets.forgetHostKeyConfirm' : 'assets.forgetCertConfirm')}
          busy={update.isPending}
          onDelete={() => { update.mutate(forget); }}
        />
      )}
    </span>
  );
}

function AssetTags({ org, asset, canWrite }: { org: string; asset: Asset; canWrite: boolean }) {
  const t = useT();
  const navigate = useNavigate();
  const update = useUpdateAsset(org, asset.id);
  const tags = useAssetTags(org, canWrite);
  // The asset version a change was made from: until the refreshed asset
  // arrives, a second change would start from stale tags.
  const [from, setFrom] = useState<string | null>(null);
  const save = (next: string[]) => {
    setFrom(asset.updated_at);
    update.mutate({ tags: next }, { onError: () => { setFrom(null); } });
  };
  const full = asset.tags.length >= MAX_TAGS;
  const busy = update.isPending || from === asset.updated_at;
  return (
    <span className="asset-tags">
      {asset.tags.length === 0 && !canWrite && <span className="f">{t('tags.none')}</span>}
      {canWrite ? (
        // One change at a time: each one replaces the whole set, computed
        // from the saved tags, so the next waits for the save and refresh.
        <TagChips tags={asset.tags} disabled={busy} onRemove={(tag) => { save(asset.tags.filter((x) => x !== tag)); }} />
      ) : (
        <TagChips tags={asset.tags} onPick={(tag) => void navigate(`/admin/assets?tag=${encodeURIComponent(tag)}`)} />
      )}
      {canWrite && !full && (
        <TagInput
          label={t('tags.add')}
          disabled={busy}
          suggestions={(tags.data?.items ?? []).map((c) => c.tag).filter((c) => !asset.tags.includes(c))}
          onAdd={(tag) => { if (!asset.tags.includes(tag)) save([...asset.tags, tag]); }}
        />
      )}
      {canWrite && full && <span className="f">{t('tags.max')}</span>}
      {update.isError && <ErrorLine error={update.error} />}
    </span>
  );
}

function EditAsset({ org, asset, onDone }: { org: string; asset: Asset; onDone: () => void }) {
  const t = useT();
  const platforms = usePlatforms();
  const nodes = useNodes(org);
  const update = useUpdateAsset(org, asset.id);
  const [name, setName] = useState(asset.name);
  const [address, setAddress] = useState(asset.address);
  const [platform, setPlatform] = useState(asset.platform);
  const [node, setNode] = useState(asset.node_id ?? '');
  const [zone, setZone] = useState(asset.zone_id ?? '');
  const [description, setDescription] = useState(asset.description);
  // Ports by protocol name; a protocol is enabled when it has an entry.
  const [ports, setPorts] = useState<Ports>(() =>
    Object.fromEntries(asset.protocols.map((p) => [p.name, String(p.port)])),
  );
  const paths = nodePaths(nodes.data?.items ?? []);
  const sortedNodes = [...paths.entries()].sort((a, b) => a[1].localeCompare(b[1]));
  const chosen = platforms.data?.items.find((p) => p.id === platform);
  const protocols = protocolsOf(chosen, ports);

  const choosePlatform = (id: string) => {
    setPlatform(id);
    const next = platforms.data?.items.find((p) => p.id === id);
    if (!next) return;
    // Keep what the new platform accepts; otherwise start from its defaults.
    setPorts(portsFor(next, ports));
  };

  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const same = (a: { name: string; port: number }[], b: { name: string; port: number }[]) =>
      a.length === b.length && a.every((p) => b.some((q) => q.name === p.name && q.port === p.port));
    const body: AssetUpdate = {
      ...(name.trim() !== asset.name ? { name: name.trim() } : {}),
      ...(address.trim() !== asset.address ? { address: address.trim() } : {}),
      ...(platform !== asset.platform ? { platform } : {}),
      ...(node !== (asset.node_id ?? '') ? { node_id: node || NO_NODE } : {}),
      ...(zone !== (asset.zone_id ?? '') ? { zone_id: zone || NO_ZONE } : {}),
      ...(description.trim() !== asset.description ? { description: description.trim() } : {}),
      ...(!same(protocols, asset.protocols) ? { protocols } : {}),
    };
    if (Object.keys(body).length === 0) {
      onDone();
      return;
    }
    update.mutate(body, { onSuccess: onDone });
  };

  return (
    <form onSubmit={submit} aria-label={t('assets.edit')} className="form">
      <label htmlFor="ea-name" className="d">
        {t('assets.name')}
      </label>
      <input id="ea-name" className="box" required maxLength={200} autoFocus value={name} onChange={(e) => { setName(e.target.value); }} />
      <label htmlFor="ea-address" className="d">
        {t('assets.address')}
      </label>
      <input id="ea-address" className="box" required maxLength={253} spellCheck={false} value={address} onChange={(e) => { setAddress(e.target.value); }} />
      <label htmlFor="ea-platform" className="d">
        {t('assets.platform')}
      </label>
      <select id="ea-platform" className="box" value={platform} onChange={(e) => { choosePlatform(e.target.value); }}>
        {platforms.data?.items.map((p) => (
          <option key={p.id} value={p.id}>
            {p.display_name}
          </option>
        ))}
      </select>
      <span className="d">{t('assets.protocols')}</span>
      <ProtocolPorts platform={chosen} ports={ports} onChange={setPorts} />
      <label htmlFor="ea-node" className="d">
        {t('assets.node')}
      </label>
      <select id="ea-node" className="box" value={node} onChange={(e) => { setNode(e.target.value); }}>
        <option value="">{t('assets.noNode')}</option>
        {sortedNodes.map(([id, path]) => (
          <option key={id} value={id}>
            {path}
          </option>
        ))}
      </select>
      <label htmlFor="ea-zone" className="d">
        {t('zones.zone')}
      </label>
      <ZoneCombo org={org} id="ea-zone" label={t('zones.zone')} value={zone} onChange={setZone} />
      <label htmlFor="ea-desc" className="d">
        {t('assets.description')}
      </label>
      <input id="ea-desc" className="box" maxLength={1000} value={description} onChange={(e) => { setDescription(e.target.value); }} />
      {protocols.length === 0 && <p className="full bad">{t('assets.protocolsNone')}</p>}
      {update.isError && (
        <div className="full">
          <ErrorLine error={update.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={update.isPending || protocols.length === 0}>
          {t('common.save')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/** Changes the credential type, the privilege flag and the description of an account. */
function EditAccount({ org, account, onDone }: { org: string; account: Account; onDone: () => void }) {
  const t = useT();
  const update = useUpdateAccount(org);
  const [type, setType] = useState(account.credential_type);
  const [privileged, setPrivileged] = useState(account.privileged);
  const [service, setService] = useState(account.service_account);
  const [description, setDescription] = useState(account.description);
  const submit = (e: SyntheticEvent) => {
    e.preventDefault();
    const body = {
      ...(type !== account.credential_type ? { credential_type: type } : {}),
      ...((privileged || service) !== account.privileged ? { privileged: privileged || service } : {}),
      ...(service !== account.service_account ? { service_account: service } : {}),
      ...(description.trim() !== account.description ? { description: description.trim() } : {}),
    };
    if (Object.keys(body).length === 0) {
      onDone();
      return;
    }
    update.mutate({ id: account.id, ...body }, { onSuccess: onDone });
  };
  return (
    <form onSubmit={submit} aria-label={t('accounts.edit', { user: account.username })} className="form">
      <div className="full sec">
        <b>{t('accounts.edit', { user: account.username })}</b>
      </div>
      <label htmlFor="ec-type" className="d">
        {t('accounts.type')}
      </label>
      <select
        id="ec-type"
        className="box"
        value={type}
        disabled={account.has_secret}
        aria-describedby={account.has_secret ? 'ec-type-help' : undefined}
        onChange={(e) => { setType(e.target.value as Account['credential_type']); }}
      >
        <option value="password">{t('accounts.password')}</option>
        <option value="ssh_key">{t('accounts.sshKey')}</option>
        <option value="token">{t('accounts.token')}</option>
        <option value="certificate">{t('accounts.certificate')}</option>
      </select>
      {account.has_secret && (
        <p id="ec-type-help" className="full f">
          {t('accounts.typeLocked')}
        </p>
      )}
      <span />
      <label className="check">
        <input type="checkbox" checked={privileged || service} disabled={service} onChange={(e) => { setPrivileged(e.target.checked); }} />
        {t('accounts.privileged')}
      </label>
      {(type === 'password' || type === 'ssh_key' || type === 'certificate') && (
        <>
          <span />
          <label className="check">
            <input type="checkbox" checked={service} onChange={(e) => { setService(e.target.checked); }} />
            {t('accounts.serviceAccount')}
          </label>
        </>
      )}
      <label htmlFor="ec-desc" className="d">
        {t('assets.description')}
      </label>
      <input id="ec-desc" className="box" maxLength={1000} autoFocus value={description} onChange={(e) => { setDescription(e.target.value); }} />
      {update.isError && (
        <div className="full">
          <ErrorLine error={update.error} />
        </div>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={update.isPending}>
          {t('common.save')} ↵
        </button>
        <button className="btn" type="button" onClick={onDone}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/**
 * What is missing before anyone, the administrator included, can open this
 * asset: an active account with its secret, then an access policy. Shown
 * while the asset is not in the caller's own targets.
 */
function AssetSetup({ org, asset, accounts, onAddAccount }: { org: string; asset: Asset; accounts: Account[] | undefined; onAddAccount: () => void }) {
  const t = useT();
  const { session } = useSession();
  const targets = useMyTargets(org);
  if (asset.status !== 'active' || !targets.data || !accounts || targets.data.assets.some((x) => x.id === asset.id)) return null;
  const active = accounts.filter((c) => c.status === 'active');
  const hasAccount = active.length > 0;
  const hasSecret = active.some((c) => c.has_secret);
  const policy = new URLSearchParams({ new: '1', user: session.user.id, asset: asset.id, name: t('noacc.policyName', { asset: asset.name }) });
  return (
    <div className="pad">
      <div className="callout setup" role="note">
        <b>{t('setup.title')}</b>
        <ol>
          <li className={hasAccount ? 'done' : ''}>
            {t('setup.account')}{' '}
            {!hasAccount && (
              <button type="button" className="link" onClick={onAddAccount}>
                {t('accounts.new')} →
              </button>
            )}
          </li>
          <li className={hasSecret ? 'done' : ''}>{t('setup.secret')}</li>
          <li>
            {t('setup.policy')} <Link to={`/admin/policies?${policy.toString()}`}>{t('noacc.addPolicy')} →</Link>
          </li>
        </ol>
      </div>
    </div>
  );
}

export function AssetDetailPage() {
  const t = useT();
  const fmt = useDateFormat();
  const { assetId = '' } = useParams();
  const { org, permissions } = useSession();
  const orgId = org?.id ?? '';
  const canWrite = permissions.has('assets:write') || permissions.has('installation:organizations:write');
  const canWriteAccounts = permissions.has('accounts:write') || permissions.has('installation:organizations:write');
  const canReadAccounts = permissions.has('accounts:read') || permissions.has('installation:organizations:read');
  const canWriteSecrets = permissions.has('secrets:write') || permissions.has('installation:organizations:write');
  const asset = useAsset(orgId, assetId);
  const accounts = useAccounts(orgId, assetId);
  const platforms = usePlatforms();
  const nodes = useNodes(orgId);
  // Account push is Secrets Autopilot's (ADR-0086).
  const modules = useModules(orgId);
  const pushEntitled = modules.data?.items.some((m) => m.id === 'secrets-autopilot' && m.entitled) ?? false;
  const update = useUpdateAsset(orgId, assetId);
  const updateAccount = useUpdateAccount(orgId);
  const deleteAccount = useDeleteAccount(orgId);
  const navigate = useNavigate();
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState(false);
  const [secretFor, setSecretFor] = useState<string | null>(null);
  const [rotateFor, setRotateFor] = useState<string | null>(null);
  const [editFor, setEditFor] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  // Disabling is a right of its own; approving deletions another (ADR-0165).
  const canDisable = permissions.has('assets:disable') || permissions.has('installation:organizations:write');
  const canApprove = permissions.has('assets:delete') || permissions.has('installation:organizations:write');

  if (asset.isPending) return <Loading />;
  if (asset.isError) return <ErrorLine error={asset.error} />;
  const a = asset.data;
  const path = a.node_id ? nodePaths(nodes.data?.items ?? []).get(a.node_id) : undefined;
  const platform = platforms.data?.items.find((p) => p.id === a.platform);
  const secretAccount = accounts.data?.items.find((c) => c.id === secretFor);
  const rotateAccount = accounts.data?.items.find((c) => c.id === rotateFor);
  // The accounts a secret can be pushed through: the other active,
  // privileged accounts of the asset with a secret, or its service account
  // signed in with an SSH certificate (ADR-0153), the service account first.
  const pushVia = (id: string) =>
    pushEntitled
      ? (accounts.data?.items ?? []).filter(
          (c) =>
            c.id !== id &&
            c.privileged &&
            c.status === 'active' &&
            (((c.credential_type === 'password' || c.credential_type === 'ssh_key') && c.has_secret) || (c.service_account && c.credential_type === 'certificate')),
        ).sort((x, y) => Number(y.service_account) - Number(x.service_account))
      : [];
  const editAccount = accounts.data?.items.find((c) => c.id === editFor);

  return (
    <>
      <div className="head">
        <span className="crumb">
          <Link to="/admin/assets">{t('assets.title')}</Link> /
        </span>
        <h1>{a.name}</h1>
        <StatusLabel status={a.status} />
        <span className="r actions">
          {canWrite && !editing && (
            <button type="button" className="btn" onClick={() => { setEditing(true); }}>
              {t('common.edit')}
            </button>
          )}
          {canDisable && (
            <button
              type="button"
              className={a.status === 'active' ? 'btn kill' : 'btn'}
              disabled={update.isPending}
              onClick={() => { update.mutate({ status: a.status === 'active' ? 'disabled' : 'active' }); }}
            >
              {a.status === 'active' ? t('assets.disable') : t('assets.enable')}
            </button>
          )}
          {!a.pending_deletion && (
            <button type="button" className="btn" onClick={() => { setAsking(true); }}>
              {t('assets.del.ask')}
            </button>
          )}
        </span>
      </div>
      {a.pending_deletion && <PendingDeletionBanner org={orgId} pending={a.pending_deletion} approver={canApprove} onDeleted={() => void navigate('/admin/assets')} />}
      {update.isError && !editing && <ErrorLine error={update.error} />}
      {asking && <RequestDeletion org={orgId} asset={a} onClose={() => { setAsking(false); }} />}
      <AssetSetup org={orgId} asset={a} accounts={accounts.data?.items} onAddAccount={() => { setAdding(true); }} />
      <div className="panes one">
        <section className="pn">
          <div className="sec">
            <b>{t('assets.identity')}</b>
          </div>
          {editing ? (
            <EditAsset key={a.updated_at} org={orgId} asset={a} onDone={() => { setEditing(false); }} />
          ) : (
          <div className="kv">
            <span>{t('assets.address')}</span>
            <span>{a.address}</span>
            <span>{t('assets.platform')}</span>
            <span>{platform?.display_name ?? a.platform}</span>
            <span>{t('assets.protocols')}</span>
            <span>{a.protocols.map((p) => `${p.name}:${String(p.port)}`).join(' ')}</span>
            <span>{t('assets.node')}</span>
            <span className="tag">{path ?? t('assets.noNode')}</span>
            <span>{t('zones.zone')}</span>
            <ZoneLine org={orgId} id={a.zone_id ?? ''} />
            {(a.ssh_host_key_fingerprint || a.protocols.some((p) => p.name === 'ssh')) && (
              <>
                <span>{t('assets.hostKey')}</span>
                <TrustedKey org={orgId} asset={a} kind="ssh" canWrite={canWrite} />
              </>
            )}
            {(a.rdp_certificate_fingerprint || a.protocols.some((p) => p.name === 'rdp')) && (
              <>
                <span>{t('assets.rdpCert')}</span>
                <TrustedKey org={orgId} asset={a} kind="rdp" canWrite={canWrite} />
                <span>{t('assets.rdpCheck')}</span>
                <RDPCheckPanel org={orgId} asset={a} canWrite={canWrite} />
              </>
            )}
            {(a.sqlserver_certificate_fingerprint || a.protocols.some((p) => p.name === 'sqlserver')) && (
              <>
                <span>{t('assets.sqlCert')}</span>
                <TrustedKey org={orgId} asset={a} kind="sqlserver" canWrite={canWrite} />
              </>
            )}
            {(a.web_certificate_fingerprint || a.protocols.some((p) => p.name === 'web')) && (
              <>
                <span>{t('assets.webCert')}</span>
                <TrustedKey org={orgId} asset={a} kind="web" canWrite={canWrite} />
              </>
            )}
            {canWrite && (a.ssh_host_key_fingerprint || a.rdp_certificate_fingerprint || a.sqlserver_certificate_fingerprint || a.web_certificate_fingerprint) && (
              <>
                <span />
                <span className="f">{t('assets.trustHint')}</span>
              </>
            )}
            <span>{t('assets.description')}</span>
            <span>{a.description || <span className="f">—</span>}</span>
            <span>{t('tags.title')}</span>
            <AssetTags org={orgId} asset={a} canWrite={canWrite} />
            <span>{t('assets.created')}</span>
            <span>{fmt.dateTime(a.created_at)}</span>
            <span>{t('assets.updated')}</span>
            <span>{fmt.dateTime(a.updated_at)}</span>
          </div>
          )}
        </section>
        {a.protocols.some((p) => p.name === 'web') && (
          <section className="pn">
            <div className="sec">
              <b>{t('assets.web')}</b>
            </div>
            <WebSettingsPanel key={a.updated_at} org={orgId} asset={a} canWrite={canWrite} />
          </section>
        )}
        <section className="pn span2">
          <div className="sec">
            <b>{t('accounts.title')}</b> {accounts.data?.items.length ?? ''}
          </div>
          {!canReadAccounts && <p className="d">{t('error.forbidden')}</p>}
          {accounts.isError && canReadAccounts && <ErrorLine error={accounts.error} />}
          {accounts.data && (
            <table>
              <thead>
                <tr>
                  <th>{t('assets.state')}</th>
                  <th>{t('accounts.username')}</th>
                  <th>{t('accounts.type')}</th>
                  <th>{t('accounts.privilegedShort')}</th>
                  <th>{t('accounts.secret')}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {accounts.data.items.length === 0 && (
                  <tr>
                    <td colSpan={6} className="empty">
                      {t('accounts.none')}
                    </td>
                  </tr>
                )}
                {accounts.data.items.map((c) => (
                  <tr key={c.id}>
                    <td>
                      <StatusLabel status={c.status} />
                    </td>
                    <td className="b">
                      {c.username}
                      {c.service_account && <span className="tag"> {t('accounts.serviceTag')}</span>}
                    </td>
                    <td>{t(credentialKey(c.credential_type))}</td>
                    <td>{c.privileged ? <span className="hi">{t('common.yes')}</span> : <span className="d">{t('common.no')}</span>}</td>
                    <td>
                      {c.has_secret ? (
                        <span className="go" title={c.secret_updated_at ? t('accounts.storedAt', { at: fmt.dateTime(c.secret_updated_at) }) : undefined}>
                          {t('accounts.stored')}
                        </span>
                      ) : (
                        <span className="f">{t('accounts.notStored')}</span>
                      )}
                      {c.secret_from_template && (
                        <>
                          {' '}
                          <Link className="tag" to={`/admin/accounts?tab=templates&t=${c.template_id ?? ''}`}>
                            {t('acct.followsShort')}
                          </Link>
                        </>
                      )}
                    </td>
                    <td className="num">
                      {c.status === 'active' && a.status === 'active' && (
                        <Link className="btn" to={`/connect/${encodeURIComponent(`${c.username}@${a.name}`)}`} title={t('accounts.connectHint')}>
                          {t('accounts.connect')}
                        </Link>
                      )}{' '}
                      {canWriteSecrets && (
                        <button
                          type="button"
                          className="btn"
                          aria-pressed={secretFor === c.id}
                          onClick={() => { setSecretFor(secretFor === c.id ? null : c.id); }}
                        >
                          {c.has_secret ? t('accounts.secretReplace') : t('accounts.secretSet')}
                        </button>
                      )}{' '}
                      {canWriteSecrets && rotatesByHand(a.platform, c.credential_type) && (c.has_secret || pushVia(c.id).length > 0) && c.status === 'active' && (
                        <button
                          type="button"
                          className="btn"
                          aria-pressed={rotateFor === c.id}
                          onClick={() => { setRotateFor(rotateFor === c.id ? null : c.id); }}
                        >
                          {t(c.has_secret ? 'rotation.button' : 'rotation.pushButton')}
                        </button>
                      )}{' '}
                      {canWriteAccounts && (
                        <button
                          type="button"
                          className="btn"
                          aria-pressed={editFor === c.id}
                          onClick={() => { setEditFor(editFor === c.id ? null : c.id); }}
                        >
                          {t('common.edit')}
                        </button>
                      )}{' '}
                      {canWriteAccounts && (
                        <button
                          type="button"
                          className="btn"
                          disabled={updateAccount.isPending}
                          onClick={() => { updateAccount.mutate({ id: c.id, status: c.status === 'active' ? 'disabled' : 'active' }); }}
                        >
                          {c.status === 'active' ? t('assets.disable') : t('assets.enable')}
                        </button>
                      )}{' '}
                      {canWriteAccounts && canWriteSecrets && (
                        <DeleteButton
                          label={t('common.delete')}
                          confirm={t('accounts.deleteConfirm', { user: c.username })}
                          busy={deleteAccount.isPending}
                          onDelete={() => {
                            if (editFor === c.id) setEditFor(null);
                            if (secretFor === c.id) setSecretFor(null);
                            if (rotateFor === c.id) setRotateFor(null);
                            deleteAccount.mutate(c.id);
                          }}
                        />
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {updateAccount.isError && !editAccount && <ErrorLine error={updateAccount.error} />}
          {deleteAccount.isError && <ErrorLine error={deleteAccount.error} />}
          {editAccount && (
            <div className="pad-top">
              <EditAccount key={editAccount.id} org={orgId} account={editAccount} onDone={() => { setEditFor(null); }} />
            </div>
          )}
          {secretAccount && (
            <div className="pad-top">
              <SecretForm key={secretAccount.id} org={orgId} account={secretAccount} onDone={() => { setSecretFor(null); }} />
            </div>
          )}
          {rotateAccount && (
            <div className="pad-top">
              <RotationPanel
                key={rotateAccount.id}
                org={orgId}
                account={rotateAccount}
                privileged={pushVia(rotateAccount.id)}
                onDone={() => { setRotateFor(null); }}
              />
            </div>
          )}
          {canWriteAccounts && (
            <div className="pad-top">
              {adding ? (
                <NewAccount org={orgId} asset={assetId} secrets={canWriteSecrets} ssh={offersSSH(a)} onDone={() => { setAdding(false); }} />
              ) : (
                <button type="button" className="btn" onClick={() => { setAdding(true); }}>
                  + {t('accounts.new')}
                </button>
              )}
            </div>
          )}
          <p className="f pad-top">{t('accounts.secretNote')}</p>
        </section>
        {takesCertificates(a) && <ClientCAPanel org={orgId} asset={a} accounts={accounts.data?.items} canWrite={canWrite} />}
        {offersSSH(a) && <SSHCAPanel org={orgId} accounts={accounts.data?.items} canWrite={canWrite} />}
      </div>
    </>
  );
}

/**
 * Whether an account of platform can be rotated from here (ADR-0139): by
 * passwd on Unix hosts, by PowerShell on Windows (passwords only).
 * Databases rotate on a Secrets Autopilot schedule.
 */
function rotatesByHand(platform: string, type: string): boolean {
  if (['linux', 'unix', 'macos', 'network'].includes(platform)) return type === 'password' || type === 'ssh_key';
  return platform === 'windows' && type === 'password';
}
