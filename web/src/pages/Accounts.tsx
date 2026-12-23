// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { SecretFields } from '../components/SecretFields';
import { SecretForm } from '../components/SecretForm';
import { credentialKey, credentialTypeOf, noSecret, secretBody, type CredentialType, type SecretInput } from '../lib/secrets';
import { AssignTemplate } from '../components/AssignTemplate';
import { NodeTree } from '../components/NodeTree';
import { DeleteButton, ErrorLine, Loading, StatusLabel } from '../components/ui';
import { useDebounced } from '../lib/debounce';
import { useDateFormat, useT } from '../lib/i18n';
import {
  useDeleteTemplate,
  useNewTemplate,
  useOrgAccounts,
  useTemplates,
  useUpdateTemplate,
  type AccountTemplate,
  type OrgAccount,
  type OrgAccountFilter,
} from '../lib/inventory';
import { useSession } from '../lib/session';
import { useModules } from '../lib/accessRequests';
import { SecretsExportPanel } from '../components/SecretsExportPanel';
import { RulesFields } from '../components/PasswordRules';
import { rulesBody, rulesDefault, rulesInput, rulesSummary, type RulesInput } from '../lib/passwordRules';

/*
 * Accounts of the whole organization, and reusable accounts (ADR-0028): an
 * account such as nimda or app defined once, with its secret, and given to
 * the assets or folders chosen.
 */

function usePerms() {
  const { org, permissions } = useSession();
  const install = permissions.has('installation:organizations:write');
  return {
    org: org?.id ?? '',
    write: permissions.has('accounts:write') || install,
    secrets: permissions.has('secrets:write') || install,
    // Never through an installation permission (ADR-0132).
    export: permissions.has('secrets:export'),
  };
}

/** A secret per asset is pushed, which is Secrets Autopilot's (ADR-0086, ADR-0154). */
function usePushEntitled(org: string) {
  const modules = useModules(org);
  return modules.data?.items.some((m) => m.id === 'secrets-autopilot' && m.entitled) ?? false;
}

type Strategy = AccountTemplate['secret_strategy'];

/** The secret strategy, with the per-asset one offered only where it can be used. */
function StrategySelect({ id, value, onChange, disabled, entitled }: { id: string; value: Strategy; onChange: (s: Strategy) => void; disabled?: boolean; entitled: boolean }) {
  const t = useT();
  return (
    <span className="win">
      <select id={id} className="box" disabled={disabled} value={value} onChange={(e) => { onChange(e.target.value === 'per_asset' ? 'per_asset' : 'shared'); }}>
        <option value="shared">{t('acct.strategyShared')}</option>
        <option value="per_asset" disabled={!entitled && value !== 'per_asset'}>
          {t('acct.strategyPerAsset')}{entitled ? '' : ` (${t('acct.perAssetEdition')})`}
        </option>
      </select>
      <details className="info-tip">
        <summary aria-label={t('acct.strategyInfo')}>ⓘ</summary>
        <p className="f">{t('acct.perAssetInfo')}</p>
      </details>
    </span>
  );
}

/** Where the secret of an account comes from, in words. */
function SecretState({ a, templates }: { a: OrgAccount; templates: Map<string, AccountTemplate> }) {
  const t = useT();
  const tpl = a.template_id ? templates.get(a.template_id) : undefined;
  if (a.secret_from_template) {
    return a.has_secret ? (
      <span className="tag">{t('acct.shared', { name: tpl?.name ?? '' })}</span>
    ) : (
      <span className="hi">{t('acct.sharedMissing', { name: tpl?.name ?? '' })}</span>
    );
  }
  return a.has_secret ? <span>{t('acct.own')}</span> : <span className="hi">{t('acct.none')}</span>;
}

function AccountsTab({ templates }: { templates: Map<string, AccountTemplate> }) {
  const t = useT();
  const p = usePerms();
  const [node, setNode] = useState('');
  const [q, setQ] = useState('');
  const [tpl, setTpl] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);
  const filter: OrgAccountFilter = {
    ...(q.trim() ? { q: q.trim() } : {}),
    ...(node ? { node_id: node } : {}),
    ...(tpl ? { template_id: tpl } : {}),
    ...(cursors.length ? { cursor: cursors[cursors.length - 1] ?? '' } : {}),
  };
  const accounts = useOrgAccounts(p.org, filter, p.org !== '');
  const items = accounts.data?.items ?? [];
  const next = accounts.data?.next_cursor;
  const reset = () => { setCursors([]); };
  return (
    <div className="acct-split">
      <NodeTree org={p.org} value={node} onChange={(id) => { setNode(id); reset(); }} />
      <div className="acct-main">
        <div className="filter">
          <span aria-hidden="true">/</span>
          <input value={q} onChange={(e) => { setQ(e.target.value); reset(); }} placeholder={t('acct.filter')} aria-label={t('acct.filter')} maxLength={200} />
          <label>
            <span className="sr-only">{t('acct.template')}</span>
            <select className="box" value={tpl} onChange={(e) => { setTpl(e.target.value); reset(); }}>
              <option value="">{t('acct.anyTemplate')}</option>
              {[...templates.values()].map((x) => (
                <option key={x.id} value={x.id}>{x.name}</option>
              ))}
            </select>
          </label>
        </div>
        {accounts.isError && <ErrorLine error={accounts.error} />}
        {accounts.isPending ? (
          <Loading />
        ) : (
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('assets.state')}</th>
                  <th>{t('accounts.username')}</th>
                  <th>{t('acct.asset')}</th>
                  <th>{t('accounts.type')}</th>
                  <th>{t('accounts.privilegedShort')}</th>
                  <th>{t('acct.secret')}</th>
                </tr>
              </thead>
              <tbody>
                {items.length === 0 && (
                  <tr><td colSpan={6} className="empty">{t('acct.noAccount')}</td></tr>
                )}
                {items.map((a) => (
                  <tr key={a.id}>
                    <td><StatusLabel status={a.status} /></td>
                    <td className="b">{a.username}</td>
                    <td><Link to={`/admin/assets/${a.asset_id}`}>{a.asset_name}</Link></td>
                    <td>{t(credentialKey(a.credential_type))}</td>
                    <td>{a.privileged ? '●' : ''}</td>
                    <td><SecretState a={a} templates={templates} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="actions pad-top pad">
          <button type="button" className="btn" disabled={cursors.length === 0} onClick={() => { setCursors((c) => c.slice(0, -1)); }}>‹</button>
          <button type="button" className="btn" disabled={!next} onClick={() => { if (next) setCursors((c) => [...c, next]); }}>›</button>
        </div>
      </div>
    </div>
  );
}

function NewTemplate({ org, secrets, onDone }: { org: string; secrets: boolean; onDone: (id?: string) => void }) {
  const t = useT();
  const create = useNewTemplate(org);
  const entitled = usePushEntitled(org);
  const [strategy, setStrategy] = useState<Strategy>('shared');
  const [rules, setRules] = useState<RulesInput>(rulesInput());
  const [pushVia, setPushVia] = useState('');
  const [secret, setSecret] = useState<SecretInput>(noSecret);
  // Set once the reusable account exists: a retry then only stores the secret.
  const [made, setMade] = useState<string | undefined>();
  // Locked from the submit on: a retry must send the secret for the type it was created with.
  const locked = made !== undefined || create.isPending;
  const [username, setUsername] = useState('');
  const [name, setName] = useState('');
  const [type, setType] = useState<CredentialType>('password');
  const [privileged, setPrivileged] = useState(false);
  const [description, setDescription] = useState('');
  const perAsset = strategy === 'per_asset';
  return (
    <form
      className="pn"
      aria-label={t('acct.newTemplate')}
      onSubmit={(e) => {
        e.preventDefault();
        create.mutate(
          {
            template: {
              username: username.trim(),
              credential_type: type,
              privileged,
              ...(name.trim() ? { name: name.trim() } : {}),
              ...(description.trim() ? { description: description.trim() } : {}),
              ...(perAsset ? { secret_strategy: strategy, ...(pushVia.trim() ? { push_via: pushVia.trim() } : {}) } : {}),
              ...(type === 'password' && !rulesDefault(rules) ? { password_rules: rulesBody(rules) } : {}),
            },
            secret: secrets && !perAsset ? secretBody(type, secret) : null,
            existing: made,
            made: setMade,
          },
          { onSuccess: (id) => { onDone(id); } },
        );
      }}
    >
      <div className="sec"><b>{t('acct.newTemplate')}</b></div>
      <div className="form">
        <label htmlFor="nt-user" className="d">{t('accounts.username')}</label>
        <input id="nt-user" className="box" required autoFocus maxLength={128} pattern="\S+" spellCheck={false} disabled={locked} placeholder="nimda" value={username} onChange={(e) => { setUsername(e.target.value); }} />
        <label htmlFor="nt-name" className="d">{t('acct.name')}</label>
        <input id="nt-name" className="box" maxLength={128} disabled={locked} placeholder={username} value={name} onChange={(e) => { setName(e.target.value); }} />
        <label htmlFor="nt-type" className="d">{t('accounts.type')}</label>
        <select id="nt-type" className="box" disabled={locked} value={type} onChange={(e) => { setType(credentialTypeOf(e.target.value)); }}>
          <option value="password">{t('accounts.password')}</option>
          <option value="ssh_key">{t('accounts.sshKey')}</option>
          {!perAsset && <option value="token">{t('accounts.token')}</option>}
        </select>
        {secrets && (
          <>
            <label htmlFor="nt-strategy" className="d">{t('acct.strategy')}</label>
            <StrategySelect
              id="nt-strategy"
              value={strategy}
              disabled={locked}
              entitled={entitled}
              onChange={(v) => { setStrategy(v); if (v === 'per_asset' && type === 'token') setType('password'); }}
            />
          </>
        )}
        {perAsset && (
          <>
            <label htmlFor="nt-via" className="d">{t('acct.pushVia')}</label>
            <input id="nt-via" className="box" maxLength={128} pattern="\S+" spellCheck={false} disabled={locked} placeholder={t('acct.pushViaAuto')} value={pushVia} onChange={(e) => { setPushVia(e.target.value); }} />
          </>
        )}
        {type === 'password' && <RulesFields id="nt-rules" value={rules} disabled={locked} onChange={setRules} />}
        {secrets && !perAsset && <SecretFields id="nt" type={type} value={secret} onChange={setSecret} />}
        <span />
        <label className="check">
          <input type="checkbox" checked={privileged} disabled={locked} onChange={(e) => { setPrivileged(e.target.checked); }} />
          {t('accounts.privileged')}
        </label>
        <label htmlFor="nt-desc" className="d">{t('assets.description')}</label>
        <input id="nt-desc" className="box" maxLength={1000} disabled={locked} value={description} onChange={(e) => { setDescription(e.target.value); }} />
        {create.isError && (
          <div className="full">
            {made !== undefined && <p className="bad">{t('accounts.madeNoSecret')}</p>}
            <ErrorLine error={create.error} />
          </div>
        )}
        <div className="full actions">
          <button className="btn pri" type="submit" disabled={create.isPending}>{made !== undefined ? t('accounts.secretSave') : t('common.create')} ↵</button>
          <button className="btn" type="button" onClick={() => { onDone(made); }}>{t('common.cancel')}</button>
        </div>
      </div>
    </form>
  );
}

/**
 * The assets that have a reusable account, found by name and shown 50 at a
 * time: the list stays readable with hundreds of assets.
 */
function Assigned({ org, template }: { org: string; template: AccountTemplate }) {
  const t = useT();
  const [q, setQ] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);
  const debounced = useDebounced(q.trim(), 250);
  const made = useOrgAccounts(
    org,
    { template_id: template.id, ...(debounced ? { q: debounced } : {}), ...(cursors.length ? { cursor: cursors[cursors.length - 1] ?? '' } : {}) },
    org !== '',
  );
  const items = made.data?.items ?? [];
  const next = made.data?.next_cursor;
  if (template.accounts === 0) return <p className="f">{t('acct.notApplied')}</p>;
  return (
    <>
      {template.accounts > 10 && (
        <input
          className="box"
          value={q}
          maxLength={200}
          placeholder={t('acct.filterAssets')}
          aria-label={t('acct.filterAssets')}
          onChange={(e) => { setQ(e.target.value); setCursors([]); }}
        />
      )}
      {made.isError && <ErrorLine error={made.error} />}
      <ul className="idn-members" aria-label={t('acct.madeFrom')}>
        {items.map((a) => (
          <li key={a.id}>
            <Link to={`/admin/assets/${a.asset_id}`}>{a.asset_name}</Link>
            <span className="d">{a.secret_from_template ? t('acct.followsShort') : t('acct.ownShort')}</span>
            {a.status !== 'active' && <StatusLabel status={a.status} />}
          </li>
        ))}
        {made.data && items.length === 0 && <li className="f">{t('acct.noAccount')}</li>}
      </ul>
      {(cursors.length > 0 || next) && (
        <div className="actions">
          <button type="button" className="btn" aria-label={t('assign.prev')} disabled={cursors.length === 0} onClick={() => { setCursors((c) => c.slice(0, -1)); }}>‹</button>
          <button type="button" className="btn" aria-label={t('assign.next')} disabled={!next} onClick={() => { if (next) setCursors((c) => [...c, next]); }}>›</button>
        </div>
      )}
    </>
  );
}

/** The secret strategy, password rules and push account of a template, changed together. */
function TemplateSettings({ org, template, secrets, onDone }: { org: string; template: AccountTemplate; secrets: boolean; onDone: () => void }) {
  const t = useT();
  const update = useUpdateTemplate(org);
  const entitled = usePushEntitled(org);
  const [strategy, setStrategy] = useState<Strategy>(template.secret_strategy);
  const [rules, setRules] = useState<RulesInput>(rulesInput(template.password_rules));
  const [pushVia, setPushVia] = useState(template.push_via);
  const typed = template.credential_type === 'password' || template.credential_type === 'ssh_key';
  return (
    <form
      className="form pad-top"
      aria-label={t('acct.settings')}
      onSubmit={(e) => {
        e.preventDefault();
        update.mutate(
          {
            id: template.id,
            body: {
              ...(strategy !== template.secret_strategy ? { secret_strategy: strategy } : {}),
              ...(template.credential_type === 'password' ? { password_rules: rulesBody(rules) } : {}),
              ...(strategy === 'per_asset' ? { push_via: pushVia.trim() } : {}),
            },
          },
          { onSuccess: onDone },
        );
      }}
    >
      {secrets && typed && (
        <>
          <label htmlFor="ts-strategy" className="d">{t('acct.strategy')}</label>
          <StrategySelect id="ts-strategy" value={strategy} entitled={entitled} onChange={setStrategy} />
        </>
      )}
      {strategy === 'per_asset' && (
        <>
          <label htmlFor="ts-via" className="d">{t('acct.pushVia')}</label>
          <input id="ts-via" className="box" maxLength={128} pattern="\S*" spellCheck={false} placeholder={t('acct.pushViaAuto')} value={pushVia} onChange={(e) => { setPushVia(e.target.value); }} />
        </>
      )}
      {template.credential_type === 'password' && <RulesFields id="ts-rules" value={rules} onChange={setRules} />}
      {update.isError && <div className="full"><ErrorLine error={update.error} /></div>}
      <div className="full actions">
        <button className="btn pri" type="submit" disabled={update.isPending}>{t('common.save')} ↵</button>
        <button className="btn" type="button" onClick={onDone}>{t('common.cancel')}</button>
      </div>
    </form>
  );
}

function TemplatePanel({ template }: { template: AccountTemplate }) {
  const t = useT();
  const fmt = useDateFormat();
  const p = usePerms();
  const [settings, setSettings] = useState(false);
  const perAsset = template.secret_strategy === 'per_asset';
  const update = useUpdateTemplate(p.org);
  const del = useDeleteTemplate(p.org);
  const [, setParams] = useSearchParams();
  const [secret, setSecret] = useState(false);
  const [assigning, setAssigning] = useState(false);
  return (
    <section className="pn idn-panel" aria-label={template.name}>
      <div className="sec">
        <b>{template.name}</b>
        <StatusLabel status={template.status} />
        <span className="r">
          <button type="button" className="btn" aria-label={t('common.close')} onClick={() => { setParams({ tab: 'templates' }, { replace: true }); }}>×</button>
        </span>
      </div>
      <div className="kv">
        <span className="d">{t('accounts.username')}</span>
        <span className="b">{template.username}</span>
        <span className="d">{t('accounts.type')}</span>
        <span>{t(credentialKey(template.credential_type))}{template.privileged ? ` · ${t('accounts.privileged')}` : ''}</span>
        <span className="d">{t('acct.secret')}</span>
        <span>
          {perAsset ? (
            t('acct.strategyPerAsset')
          ) : template.has_secret ? (
            t('acct.secretSet', { at: template.secret_updated_at ? fmt.dateTime(template.secret_updated_at) : '' })
          ) : (
            <span className="hi">{t('acct.none')}</span>
          )}
        </span>
        {perAsset && (
          <>
            <span className="d">{t('acct.pushVia')}</span>
            <span className="b">{template.push_via || t('acct.pushViaAuto')}</span>
          </>
        )}
        {template.credential_type === 'password' && (
          <>
            <span className="d">{t('acct.rules')}</span>
            <span>{rulesSummary(t, template.password_rules)}</span>
          </>
        )}
        <span className="d">{t('acct.madeFrom')}</span>
        <span>{t('acct.following', { n: template.accounts, following: template.following })}</span>
      </div>
      {settings && <TemplateSettings org={p.org} template={template} secrets={p.secrets} onDone={() => { setSettings(false); }} />}
      {p.secrets && !perAsset && (
        secret ? (
          <SecretForm org={p.org} account={template} template onDone={() => { setSecret(false); }} />
        ) : (
          <div className="actions pad-top">
            <button type="button" className="btn" onClick={() => { setSecret(true); }}>
              {template.has_secret ? t('acct.changeSecret') : t('acct.setSecret')}
            </button>
            <span className="f">{t('acct.secretHint')}</span>
          </div>
        )
      )}
      <div className="sec pad-top">
        <b>{t('acct.madeFrom')}</b> <span className="d">{template.accounts}</span>
        {p.write && (
          <span className="r">
            <button type="button" className="btn pri" disabled={template.status !== 'active'} title={template.status !== 'active' ? t('acct.disabledHint') : undefined} onClick={() => { setAssigning(true); }}>
              {t('assign.open')}
            </button>
          </span>
        )}
      </div>
      <Assigned org={p.org} template={template} />
      {assigning && <AssignTemplate org={p.org} template={template} onClose={() => { setAssigning(false); }} />}
      {p.write && (
        <div className="actions pad-top danger">
          <span className="d">{t('acct.manage')}</span>
          {!settings && (
            <button type="button" className="btn" onClick={() => { setSettings(true); }}>
              {t('acct.settings')}
            </button>
          )}
          <button
            type="button"
            className="btn"
            disabled={update.isPending}
            onClick={() => { update.mutate({ id: template.id, body: { status: template.status === 'active' ? 'disabled' : 'active' } }); }}
          >
            {template.status === 'active' ? t('idn.disable') : t('idn.enable')}
          </button>
          {template.accounts === 0 && p.secrets && (
            <DeleteButton
              label={t('common.delete')}
              confirm={t('acct.deleteConfirm')}
              busy={del.isPending}
              onDelete={() => { del.mutate(template.id, { onSuccess: () => { setParams({ tab: 'templates' }, { replace: true }); } }); }}
            />
          )}
        </div>
      )}
      {update.isError && <ErrorLine error={update.error} />}
      {del.isError && <ErrorLine error={del.error} />}
    </section>
  );
}

function TemplatesTab({ templates, pending }: { templates: AccountTemplate[]; pending: boolean }) {
  const t = useT();
  const p = usePerms();
  const [params, setParams] = useSearchParams();
  const creating = params.get('new') === '1' && p.write;
  const selected = templates.find((x) => x.id === params.get('t'));
  const open = (id: string) => { setParams({ tab: 'templates', t: id }, { replace: true }); };
  return (
    <>
      <div className="pad">
        <p className="callout">{t('acct.templatesHint')}</p>
      </div>
      {creating && <NewTemplate org={p.org} secrets={p.secrets} onDone={(id) => { setParams(id ? { tab: 'templates', t: id } : { tab: 'templates' }, { replace: true }); }} />}
      {pending ? (
        <Loading />
      ) : (
        <div className={selected ? 'idn-split' : undefined}>
          <div className="wrap">
            <table>
              <thead>
                <tr>
                  <th>{t('assets.state')}</th>
                  <th>{t('acct.name')}</th>
                  <th>{t('accounts.username')}</th>
                  <th>{t('accounts.type')}</th>
                  <th>{t('acct.secret')}</th>
                  <th className="num">{t('acct.assets')}</th>
                </tr>
              </thead>
              <tbody>
                {templates.length === 0 && (
                  <tr><td colSpan={6} className="empty">{t('acct.noTemplate')}</td></tr>
                )}
                {templates.map((x) => (
                  <tr key={x.id} className={`row${x.id === selected?.id ? ' sel' : ''}`} aria-selected={x.id === selected?.id} onClick={() => { open(x.id); }}>
                    <td><StatusLabel status={x.status} /></td>
                    <td>
                      <a className="b" href={`?tab=templates&t=${x.id}`} onClick={(e) => { e.preventDefault(); open(x.id); }}>{x.name}</a>
                    </td>
                    <td>{x.username}{x.privileged ? ' ●' : ''}</td>
                    <td>{t(credentialKey(x.credential_type))}</td>
                    <td>{x.has_secret ? t('acct.secretOk') : <span className="hi">{t('acct.none')}</span>}</td>
                    <td className="num">{x.accounts}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selected && <TemplatePanel key={selected.id} template={selected} />}
        </div>
      )}
    </>
  );
}

export function AccountsPage() {
  const t = useT();
  const p = usePerms();
  const [params, setParams] = useSearchParams();
  const tab = params.get('tab') === 'templates' ? 'templates' : 'accounts';
  const [exporting, setExporting] = useState(false);
  const templates = useTemplates(p.org, p.org !== '');
  const list = templates.data?.items ?? [];
  const byId = new Map(list.map((x) => [x.id, x]));
  return (
    <>
      <div className="head">
        <h1>{t('acct.title')}</h1>
        <span className="d">{t('acct.subtitle')}</span>
        {(p.write || p.export) && (
          <span className="r actions">
            {p.export && (
              <button className="btn" type="button" aria-pressed={exporting} onClick={() => { setExporting(!exporting); }}>
                {t('sx.button')}
              </button>
            )}
            {p.write && (
              <button className="btn pri" type="button" onClick={() => { setParams({ tab: 'templates', new: '1' }, { replace: true }); }}>
                + {t('acct.newTemplate')}
              </button>
            )}
          </span>
        )}
      </div>
      {exporting && p.export && <SecretsExportPanel org={p.org} onClose={() => { setExporting(false); }} />}
      <div className="filter">
        <span className="tabs" role="group" aria-label={t('acct.title')}>
          <button type="button" className={`tab${tab === 'accounts' ? ' on' : ''}`} aria-pressed={tab === 'accounts'} onClick={() => { setParams({}, { replace: true }); }}>
            {t('acct.tabAccounts')}
          </button>
          <button type="button" className={`tab${tab === 'templates' ? ' on' : ''}`} aria-pressed={tab === 'templates'} onClick={() => { setParams({ tab: 'templates' }, { replace: true }); }}>
            {t('acct.tabTemplates')} {templates.data ? String(list.length) : ''}
          </button>
        </span>
      </div>
      {templates.isError && <ErrorLine error={templates.error} />}
      {tab === 'accounts' ? <AccountsTab templates={byId} /> : <TemplatesTab templates={list} pending={templates.isPending} />}
    </>
  );
}
