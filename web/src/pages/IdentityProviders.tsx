// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { useSearchParams } from 'react-router';
import { GroupCombo } from '../components/GroupCombo';
import { DeleteButton, ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import {
  CLAIM_DEFAULTS,
  SAML_DEFAULTS,
  createBody,
  updateBody,
  useDeleteProvider,
  useGroupMappings,
  useIdentityProviders,
  useNewProvider,
  useSetClientSecret,
  useSetGroupMappings,
  useIssueSCIMToken,
  useRevokeSCIMToken,
  useSCIM,
  useTestProvider,
  useUpdateProvider,
  type Fields,
  type IdentityProvider,
} from '../lib/sso';

/*
 * Identity providers (ADR-0031, ADR-0058): OpenID Connect or SAML 2.0
 * single sign-on for the organization. A provider is registered here and
 * at the provider (with the redirect URI, or BastionOS' SAML metadata,
 * shown), tested, then offered on the login page. Groups the provider
 * sends are mapped to BastionOS groups.
 */

function usePerms() {
  const { org, permissions } = useSession();
  return {
    org: org?.id ?? '',
    write: permissions.has('identity_providers:write') || permissions.has('installation:organizations:write'),
  };
}

const EMPTY: Fields = {
  protocol: 'oidc',
  idp_metadata: '',
  name: '',
  issuer: '',
  client_id: '',
  scopes: '',
  username_claim: '',
  display_name_claim: '',
  email_claim: '',
  groups_claim: '',
  create_users: true,
  mfa: 'provider',
  show_on_login: true,
  through_relays: false,
};

function fieldsOf(p: IdentityProvider): Fields {
  return {
    protocol: p.protocol,
    idp_metadata: p.idp_metadata ?? '',
    name: p.name,
    issuer: p.issuer,
    client_id: p.client_id,
    scopes: p.scopes,
    username_claim: p.username_claim,
    display_name_claim: p.display_name_claim,
    email_claim: p.email_claim,
    groups_claim: p.groups_claim,
    create_users: p.create_users,
    mfa: p.mfa,
    show_on_login: p.show_on_login,
    through_relays: p.through_relays,
  };
}

const CLAIMS = [
  ['scopes', 'idp.scopes'],
  ['username_claim', 'idp.usernameClaim'],
  ['display_name_claim', 'idp.displayNameClaim'],
  ['email_claim', 'idp.emailClaim'],
] as const satisfies readonly (readonly [keyof typeof CLAIM_DEFAULTS, Key])[];

/** The redirect URI to register at the provider, or why there is none. */
function RedirectURI({ uri }: { uri: string }) {
  const t = useT();
  if (!uri) return <span className="hi">{t('idp.noPublicURL')}</span>;
  return <code className="b" style={{ userSelect: 'all', wordBreak: 'break-all' }}>{uri}</code>;
}

/** What to declare at a SAML identity provider: BastionOS' metadata, or its entity ID and ACS. */
function SAMLServiceProvider({ p }: { p: IdentityProvider }) {
  const t = useT();
  return (
    <>
      <span>{t('idp.spMetadata')}</span>
      <span>
        {p.sp_metadata_url ? (
          <a className="b" href={p.sp_metadata_url} target="_blank" rel="noreferrer" style={{ wordBreak: 'break-all' }}>{p.sp_metadata_url}</a>
        ) : (
          <span className="hi">{t('idp.noPublicURL')}</span>
        )}
      </span>
      <span>{t('idp.samlEntityID')}</span>
      <span><RedirectURI uri={p.client_id} /></span>
      <span>{t('idp.acsURL')}</span>
      <span><RedirectURI uri={p.acs_url ?? ''} /></span>
    </>
  );
}

const MAX_METADATA = 262144;

/** The identity provider's metadata: pasted, or read from a file. */
function MetadataField({ value, disabled, onChange }: { value: string; disabled: boolean; onChange: (v: string) => void }) {
  const t = useT();
  const [tooBig, setTooBig] = useState(false);
  return (
    <>
      <label htmlFor="idp-metadata" className="d">{t('idp.metadata')}</label>
      <textarea
        id="idp-metadata"
        className="box"
        required
        rows={6}
        spellCheck={false}
        maxLength={MAX_METADATA}
        disabled={disabled}
        placeholder={'<EntityDescriptor entityID="…">'}
        value={value}
        onChange={(e) => { onChange(e.target.value); }}
      />
      <span />
      <span className="f">
        {t('idp.metadataHint')}{' '}
        <label className="link">
          {t('idp.metadataFile')}
          <input
            type="file"
            accept=".xml,application/xml,text/xml,application/samlmetadata+xml"
            disabled={disabled}
            hidden
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.target.value = '';
              if (!file) return;
              setTooBig(file.size > MAX_METADATA);
              if (file.size <= MAX_METADATA) void file.text().then(onChange);
            }}
          />
        </label>
        {tooBig && <span className="bad"> · {t('idp.metadataTooBig')}</span>}
      </span>
    </>
  );
}

function ProviderForm({
  initial,
  editing,
  busy,
  locked,
  secret,
  onSecret,
  onSubmit,
  onCancel,
  submitLabel,
}: {
  initial: Fields;
  editing: boolean;
  busy: boolean;
  locked: boolean;
  secret?: string;
  onSecret?: (s: string) => void;
  onSubmit: (f: Fields) => void;
  onCancel: () => void;
  submitLabel: string;
}) {
  const t = useT();
  const [f, setF] = useState(initial);
  const set = <K extends keyof Fields>(k: K, v: Fields[K]) => { setF((x) => ({ ...x, [k]: v })); };
  const saml = f.protocol === 'saml';
  const defaults = saml ? SAML_DEFAULTS : CLAIM_DEFAULTS;
  return (
    <form className="form" onSubmit={(e) => { e.preventDefault(); onSubmit(f); }} aria-label={submitLabel}>
      {!editing && (
        <>
          <span className="d" id="idp-protocol">{t('idp.protocol')}</span>
          <span className="tabs" role="radiogroup" aria-labelledby="idp-protocol">
            {(['oidc', 'saml'] as const).map((k) => (
              <button
                key={k}
                type="button"
                role="radio"
                aria-checked={f.protocol === k}
                className={`tab${f.protocol === k ? ' on' : ''}`}
                disabled={locked}
                onClick={() => { set('protocol', k); }}
              >
                {k === 'saml' ? t('idp.protocolSAML') : t('idp.protocolOIDC')}
              </button>
            ))}
          </span>
        </>
      )}
      <label htmlFor="idp-name" className="d">{t('idp.name')}</label>
      <input id="idp-name" className="box" required autoFocus={!editing} maxLength={128} disabled={locked} placeholder={saml ? 'ADFS' : 'Entra ID'} value={f.name} onChange={(e) => { set('name', e.target.value); }} />
      {saml && <MetadataField value={f.idp_metadata} disabled={locked} onChange={(v) => { set('idp_metadata', v); }} />}
      {!saml && (
        <>
          <label htmlFor="idp-issuer" className="d">{t('idp.issuer')}</label>
          <input
            id="idp-issuer"
            className="box"
            required
            spellCheck={false}
            maxLength={512}
            pattern="[Hh][Tt][Tt][Pp][Ss]?://.+"
            disabled={locked}
            placeholder="https://login.microsoftonline.com/<tenant>/v2.0"
            value={f.issuer}
            onChange={(e) => { set('issuer', e.target.value); }}
          />
          <span />
          <span className="f">{t('idp.issuerHint')}</span>
          <label htmlFor="idp-client" className="d">{t('idp.clientId')}</label>
          <input id="idp-client" className="box" required spellCheck={false} maxLength={256} disabled={locked} value={f.client_id} onChange={(e) => { set('client_id', e.target.value); }} />
          {onSecret && (
            <>
              <label htmlFor="idp-secret" className="d">{t('idp.clientSecret')}</label>
              <input id="idp-secret" className="box" type="password" autoComplete="new-password" maxLength={1024} value={secret ?? ''} onChange={(e) => { onSecret(e.target.value); }} />
              <span />
              <span className="f">{t('idp.clientSecretHint')}</span>
            </>
          )}
        </>
      )}
      <label htmlFor="idp-groups_claim" className="d">{saml ? t('idp.groupsAttribute') : t('idp.groupsClaim')}</label>
      <input id="idp-groups_claim" className="box" spellCheck={false} maxLength={saml ? 256 : 64} disabled={locked} placeholder={saml ? 'memberOf' : 'groups'} value={f.groups_claim} onChange={(e) => { set('groups_claim', e.target.value); }} />
      <span />
      <span className="f">{t('idp.groupsClaimHint')}</span>
      <details className="full">
        <summary className="d">{saml ? t('idp.attributes') : t('idp.claims')}</summary>
        <div className="form">
          {CLAIMS.filter(([k]) => !saml || k !== 'scopes').map(([k, label]) => (
            <span key={k} style={{ display: 'contents' }}>
              <label htmlFor={`idp-${k}`} className="d">{t(label)}</label>
              <input
                id={`idp-${k}`}
                className="box"
                spellCheck={false}
                maxLength={k === 'scopes' ? 512 : saml ? 256 : 64}
                disabled={locked}
                placeholder={k === 'scopes' ? CLAIM_DEFAULTS.scopes : defaults[k]}
                value={f[k]}
                onChange={(e) => { set(k, e.target.value); }}
              />
            </span>
          ))}
          {saml && (
            <>
              <span />
              <span className="f">{t('idp.attributesHint')}</span>
            </>
          )}
        </div>
      </details>
      <label htmlFor="idp-mfa" className="d">{t('idp.mfa')}</label>
      <select id="idp-mfa" className="box" disabled={locked} value={f.mfa} onChange={(e) => { set('mfa', e.target.value === 'local' ? 'local' : 'provider'); }}>
        <option value="provider">{t('idp.mfaProvider')}</option>
        <option value="local">{t('idp.mfaLocal')}</option>
      </select>
      <span />
      <label className="check">
        <input type="checkbox" checked={f.create_users} disabled={locked} onChange={(e) => { set('create_users', e.target.checked); }} />
        {t('idp.createUsers')}
      </label>
      <span />
      <label className="check">
        <input type="checkbox" checked={f.show_on_login} disabled={locked} onChange={(e) => { set('show_on_login', e.target.checked); }} />
        {t('idp.showOnLogin')}
      </label>
      {!saml && (
        <>
          <span />
          <label className="check">
            <input type="checkbox" checked={f.through_relays} disabled={locked} onChange={(e) => { set('through_relays', e.target.checked); }} />
            {t('idp.throughRelays')}
          </label>
        </>
      )}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={busy}>{submitLabel} ↵</button>
        <button className="btn" type="button" onClick={onCancel}>{t('common.cancel')}</button>
      </div>
    </form>
  );
}

function NewProvider({ org, onDone }: { org: string; onDone: (id?: string) => void }) {
  const t = useT();
  const create = useNewProvider(org);
  const [secret, setSecret] = useState('');
  // Set once the provider exists: a retry then only stores the secret.
  const [made, setMade] = useState<string | undefined>();
  return (
    <section className="pn" aria-label={t('idp.new')}>
      <div className="sec"><b>{t('idp.new')}</b></div>
      <ProviderForm
        initial={EMPTY}
        editing={false}
        busy={create.isPending}
        locked={made !== undefined || create.isPending}
        secret={secret}
        onSecret={setSecret}
        submitLabel={made !== undefined ? t('idp.saveSecret') : t('common.create')}
        onCancel={() => { onDone(made); }}
        onSubmit={(f) => {
          create.mutate({ body: createBody(f), secret: f.protocol === 'saml' ? '' : secret, existing: made, made: setMade }, { onSuccess: (id) => { onDone(id); } });
        }}
      />
      {create.isError && (
        <>
          {made !== undefined && <p className="bad pad">{t('idp.madeNoSecret')}</p>}
          <ErrorLine error={create.error} />
        </>
      )}
    </section>
  );
}

function SettingsTab({ p, write }: { p: IdentityProvider; write: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = usePerms();
  const update = useUpdateProvider(org);
  const del = useDeleteProvider(org);
  const secret = useSetClientSecret(org);
  const test = useTestProvider(org);
  const [, setParams] = useSearchParams();
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const saml = p.protocol === 'saml';
  if (editing) {
    return (
      <div className="pad">
        <ProviderForm
          initial={fieldsOf(p)}
          editing
          busy={update.isPending}
          locked={update.isPending}
          submitLabel={t('common.save')}
          onCancel={() => { setEditing(false); update.reset(); }}
          onSubmit={(f) => {
            update.mutate({ id: p.id, body: updateBody(f) }, {
              // Another provider or client: its secret is asked at once.
              onSuccess: (d) => { setEditing(false); if (p.has_client_secret && !d.has_client_secret) { setSaved(false); setValue(''); } },
            });
          }}
        />
        {update.isError && <ErrorLine error={update.error} />}
      </div>
    );
  }
  return (
    <div className="pad">
      {saml && <p className="callout">{t('idp.samlHint')}</p>}
      <div className="kv">
        <span>{t('idp.protocol')}</span>
        <span>{saml ? t('idp.protocolSAML') : t('idp.protocolOIDC')}</span>
        {saml ? (
          <>
            <SAMLServiceProvider p={p} />
            <span>{t('idp.idpEntityID')}</span>
            <span className="b" style={{ wordBreak: 'break-all' }}>{p.issuer}</span>
          </>
        ) : (
          <>
            <span>{t('idp.redirectURI')}</span>
            <span><RedirectURI uri={p.redirect_uri} /></span>
            <span>{t('idp.issuer')}</span>
            <span className="b">{p.issuer}</span>
            <span>{t('idp.clientId')}</span>
            <span>{p.client_id}</span>
            <span>{t('idp.clientSecret')}</span>
            <span>{p.has_client_secret ? t('idp.secretSet') : <span className="d">{t('idp.publicClient')}</span>}</span>
          </>
        )}
        {CLAIMS.filter(([k]) => !saml || k !== 'scopes').map(([k, label]) => (
          <span key={k} style={{ display: 'contents' }}>
            <span>{t(label)}</span>
            <span>{p[k]}</span>
          </span>
        ))}
        <span>{saml ? t('idp.groupsAttribute') : t('idp.groupsClaim')}</span>
        <span>{p.groups_claim || <span className="d">{t('idp.noGroups')}</span>}</span>
        <span>{t('idp.mfa')}</span>
        <span>{p.mfa === 'local' ? t('idp.mfaLocal') : t('idp.mfaProvider')}</span>
        <span>{t('idp.createUsersShort')}</span>
        <span>{p.create_users ? t('common.yes') : t('common.no')}</span>
        <span>{t('idp.showOnLoginShort')}</span>
        <span>{p.show_on_login ? t('common.yes') : t('common.no')}</span>
        {!saml && (
          <>
            <span>{t('idp.throughRelaysShort')}</span>
            <span>{p.through_relays ? t('common.yes') : t('common.no')}</span>
          </>
        )}
        <span>{t('idn.created')}</span>
        <span>{fmt.dateTime(p.created_at)}</span>
      </div>
      {write && (
        <>
          {value === null ? (
            <div className="actions pad-top">
              <button type="button" className="btn" disabled={test.isPending} onClick={() => { test.mutate(p.id); }}>{t('idp.test')}</button>
              <button type="button" className="btn" onClick={() => { setEditing(true); }}>{t('idp.edit')}</button>
              {!saml && (
                <button type="button" className="btn" onClick={() => { setSaved(false); setValue(''); }}>
                  {p.has_client_secret ? t('idp.changeSecret') : t('idp.setSecret')}
                </button>
              )}
              {saved && <span className="d" role="status">{t('idp.secretSaved')}</span>}
              {test.isPending && <span className="d" role="status">{t('dir.running')} <span className="cur" /></span>}
            </div>
          ) : (
            <form
              className="form pad-top"
              aria-label={t('idp.setSecret')}
              onSubmit={(e) => {
                e.preventDefault();
                secret.mutate({ id: p.id, secret: value }, { onSuccess: () => { setValue(null); setSaved(true); } });
              }}
            >
              {update.isSuccess && !p.has_client_secret && <p className="full callout">{t('common.secretAgain')}</p>}
              <label htmlFor="idp-newsecret" className="d">{t('idp.clientSecret')}</label>
              <input id="idp-newsecret" className="box" type="password" autoComplete="new-password" required autoFocus maxLength={1024} value={value} onChange={(e) => { setValue(e.target.value); }} />
              <div className="full actions">
                <button type="submit" className="btn pri" disabled={secret.isPending}>{t('common.save')} ↵</button>
                <button type="button" className="btn" onClick={() => { setValue(null); secret.reset(); }}>{t('common.cancel')}</button>
              </div>
              {secret.isError && <div className="full"><ErrorLine error={secret.error} /></div>}
            </form>
          )}
          {test.data && (
            test.data.ok ? (
              <p className="callout pad-top" role="status">{t(saml ? 'idp.testOkSAML' : 'idp.testOk', { endpoint: test.data.authorization_endpoint ?? '' })}</p>
            ) : (
              <p role="alert" className="callout bad">{t('idp.testFailed')}{test.data.message && <span className="d"> · {test.data.message}</span>}</p>
            )
          )}
          {test.isError && <ErrorLine error={test.error} />}
          <div className="actions pad-top danger">
            <span className="d">{t('dir.manage')}</span>
            <button
              type="button"
              className="btn"
              disabled={update.isPending}
              onClick={() => { update.mutate({ id: p.id, body: { status: p.status === 'active' ? 'disabled' : 'active' } }); }}
            >
              {p.status === 'active' ? t('idn.disable') : t('idn.enable')}
            </button>
            <DeleteButton
              label={t('common.delete')}
              confirm={t('idp.deleteConfirm')}
              busy={del.isPending}
              onDelete={() => { del.mutate(p.id, { onSuccess: () => { setParams({}, { replace: true }); } }); }}
            />
          </div>
          <p className="f">{t('idp.deleteHint')}</p>
          {update.isError && <ErrorLine error={update.error} />}
          {del.isError && <ErrorLine error={del.error} />}
        </>
      )}
    </div>
  );
}

/**
 * Values of the groups claim mapped to BastionOS groups. The whole mapping
 * is saved at once; a filter keeps a long mapping readable.
 */
function GroupsTab({ p, write }: { p: IdentityProvider; write: boolean }) {
  const t = useT();
  const { org } = usePerms();
  const current = useGroupMappings(org, p.id);
  const save = useSetGroupMappings(org, p.id);
  const [q, setQ] = useState('');
  const [value, setValue] = useState('');
  const [group, setGroup] = useState<string | undefined>();
  const items = current.data?.items ?? [];
  const needle = q.trim().toLowerCase();
  const shown = needle ? items.filter((m) => m.value.toLowerCase().includes(needle) || (m.group_name ?? '').toLowerCase().includes(needle)) : items;
  const plain = items.map((m) => ({ value: m.value, group_id: m.group_id }));
  const taken = items.some((m) => m.value === value.trim());
  return (
    <>
      <div className="pad">
        <p className="callout">{p.groups_claim ? t('idp.groupsHint', { claim: p.groups_claim }) : t('idp.groupsOff')}</p>
      </div>
      {/* The whole mapping is saved at once: adding before the current one
          has loaded would drop the others. */}
      {write && current.isSuccess && (
        <form
          className="filter"
          aria-label={t('idp.addMapping')}
          onSubmit={(e) => {
            e.preventDefault();
            const v = value.trim();
            if (!v || !group || taken) return;
            save.mutate([...plain, { value: v, group_id: group }], { onSuccess: () => { setValue(''); setGroup(undefined); } });
          }}
        >
          <input className="box" value={value} maxLength={256} required spellCheck={false} placeholder={t('idp.claimValue')} aria-label={t('idp.claimValue')} onChange={(e) => { setValue(e.target.value); }} />
          <span className="d">→</span>
          <GroupCombo org={org} id="idp-map-group" label={t('idp.mapTo')} placeholder={t('idp.mapTo')} value={group} onPick={setGroup} />
          <button type="submit" className="btn pri" disabled={save.isPending || !group || !value.trim() || taken}>+ {t('idp.addMapping')}</button>
          {taken && <span className="hi">{t('idp.valueTaken')}</span>}
        </form>
      )}
      <div className="filter">
        <span aria-hidden="true">/</span>
        <input value={q} maxLength={200} placeholder={t('idp.filterMappings')} aria-label={t('idp.filterMappings')} onChange={(e) => { setQ(e.target.value); }} />
        <span className="d r">{t('idp.mappingCount', { n: items.length })}</span>
      </div>
      {current.isError && <ErrorLine error={current.error} />}
      {save.isError && <ErrorLine error={save.error} />}
      {current.isPending ? (
        <Loading />
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('idp.claimValue')}</th>
                <th>{t('dir.bastionGroup')}</th>
                {write && <th />}
              </tr>
            </thead>
            <tbody>
              {shown.length === 0 && (
                <tr><td colSpan={write ? 3 : 2} className="empty">{t('idp.noMapping')}</td></tr>
              )}
              {shown.map((m) => (
                <tr key={m.value}>
                  <td className="b">{m.value}</td>
                  <td>{m.group_name ?? m.group_id}</td>
                  {write && (
                    <td className="num">
                      <button
                        type="button"
                        className="btn"
                        aria-label={t('idp.removeMapping', { value: m.value })}
                        disabled={save.isPending}
                        onClick={() => { save.mutate(plain.filter((x) => x.value !== m.value)); }}
                      >
                        ×
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

type Tab = 'settings' | 'groups' | 'scim';
const TABS: readonly [Tab, Key][] = [
  ['settings', 'idp.tabSettings'],
  ['groups', 'idp.tabGroups'],
  ['scim', 'idp.tabSCIM'],
];

/**
 * SCIM provisioning (ADR-0103): the base URL and a token to set in the
 * provider, which then creates, changes and deactivates users and groups.
 * The token is shown once.
 */
function SCIMTab({ p, write }: { p: IdentityProvider; write: boolean }) {
  const t = useT();
  const fmt = useDateFormat();
  const { org } = usePerms();
  const st = useSCIM(org, p.id);
  const issue = useIssueSCIMToken(org, p.id);
  const revoke = useRevokeSCIMToken(org, p.id);
  if (st.isPending) return <Loading />;
  if (st.isError) return <ErrorLine error={st.error} />;
  const s = st.data;
  return (
    <div>
      <div className="sec">
        <b>{t('idp.scim')}</b> <span className={s.enabled ? 'go' : 'd'}>{s.enabled ? t('idp.scimOn') : t('idp.scimOff')}</span>
      </div>
      <p className="f">{t('idp.scimHint')}</p>
      <div className="set">
        <span className="d">{t('idp.scimURL')}</span>
        <code className="b" style={{ userSelect: 'all', wordBreak: 'break-all' }}>{s.base_url}</code>
      </div>
      {s.created_at && (
        <div className="set">
          <span className="d">{t('idp.scimSince')}</span>
          <span>
            {fmt.dateTime(s.created_at)}
            {s.last_used_at ? ` · ${t('idp.scimUsed', { at: fmt.dateTime(s.last_used_at) })}` : ` · ${t('idp.scimNeverUsed')}`}
          </span>
        </div>
      )}
      {issue.data && (
        <div className="callout" role="status">
          <p>{t('idp.scimTokenOnce')}</p>
          <code className="b" style={{ userSelect: 'all', wordBreak: 'break-all' }} aria-label={t('idp.scimToken')}>{issue.data.token}</code>
        </div>
      )}
      {write && (
        <div className="actions">
          <button type="button" className="btn pri" disabled={issue.isPending} onClick={() => { issue.mutate(); }}>
            {s.enabled ? t('idp.scimRenew') : t('idp.scimIssue')}
          </button>
          {s.enabled && (
            <button type="button" className="btn kill" disabled={revoke.isPending} onClick={() => { issue.reset(); revoke.mutate(); }}>
              {t('idp.scimRevoke')}
            </button>
          )}
        </div>
      )}
      {issue.isError && <ErrorLine error={issue.error} />}
      {revoke.isError && <ErrorLine error={revoke.error} />}
      <p className="f">{t('idp.scimRules')}</p>
    </div>
  );
}

function ProviderView({ p, write }: { p: IdentityProvider; write: boolean }) {
  const t = useT();
  const [params, setParams] = useSearchParams();
  const raw = params.get('tab');
  const tab: Tab = TABS.some(([k]) => k === raw) ? (raw as Tab) : 'settings';
  return (
    <section aria-label={p.name}>
      <div className="filter">
        <span className="tabs" role="group" aria-label={p.name}>
          {TABS.map(([k, label]) => (
            <button key={k} type="button" className={`tab${tab === k ? ' on' : ''}`} aria-pressed={tab === k} onClick={() => { setParams({ p: p.id, ...(k === 'settings' ? {} : { tab: k }) }, { replace: true }); }}>
              {t(label)}
            </button>
          ))}
        </span>
      </div>
      {tab === 'settings' && <SettingsTab p={p} write={write} />}
      {tab === 'groups' && <GroupsTab p={p} write={write} />}
      {tab === 'scim' && <SCIMTab p={p} write={write} />}
    </section>
  );
}

export function IdentityProvidersPage() {
  const t = useT();
  const p = usePerms();
  const [params, setParams] = useSearchParams();
  const list = useIdentityProviders(p.org, p.org !== '');
  const items = list.data?.items ?? [];
  const creating = params.get('new') === '1' && p.write;
  const selected = items.find((x) => x.id === params.get('p')) ?? (items.length === 1 && !creating ? items[0] : undefined);
  return (
    <>
      <div className="head">
        <h1>{t('idp.title')}</h1>
        <span className="d">{t('idp.subtitle')}</span>
        {p.write && (
          <span className="r actions">
            <button className="btn pri" type="button" onClick={() => { setParams({ new: '1' }, { replace: true }); }}>+ {t('idp.new')}</button>
          </span>
        )}
      </div>
      {list.isError && <ErrorLine error={list.error} />}
      {creating && <NewProvider org={p.org} onDone={(id) => { setParams(id ? { p: id } : {}, { replace: true }); }} />}
      {list.isPending ? (
        <Loading />
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('assets.state')}</th>
                <th>{t('idp.name')}</th>
                <th>{t('idp.protocol')}</th>
                <th>{t('idp.issuer')}</th>
                <th>{t('idp.mfa')}</th>
                <th>{t('idp.showOnLoginShort')}</th>
              </tr>
            </thead>
            <tbody>
              {items.length === 0 && (
                <tr><td colSpan={6} className="empty">{t('idp.none')}</td></tr>
              )}
              {items.map((x) => (
                <tr key={x.id} className={`row${x.id === selected?.id ? ' sel' : ''}`} aria-selected={x.id === selected?.id} onClick={() => { setParams({ p: x.id }, { replace: true }); }}>
                  <td><StatusLabel status={x.status} /></td>
                  <td>
                    <a className="b" href={`?p=${x.id}`} onClick={(e) => { e.preventDefault(); setParams({ p: x.id }, { replace: true }); }}>{x.name}</a>
                  </td>
                  <td>{x.protocol === 'saml' ? 'SAML' : 'OIDC'}</td>
                  <td className="d">{x.issuer}</td>
                  <td>{x.mfa === 'local' ? t('idp.mfaLocalShort') : t('idp.mfaProviderShort')}</td>
                  <td>{x.show_on_login ? t('common.yes') : t('common.no')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selected && !creating && <ProviderView key={selected.id} p={selected} write={p.write} />}
    </>
  );
}
