// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useState } from 'react';
import { CopyButton, DeleteButton, ErrorLine, Loading } from '../components/ui';
import {
  gatewayHost,
  hasToken,
  kubeconfig,
  kubeconfigName,
  kubectlCommand,
  mongoshCommand,
  mongoURI,
  mysqlCommand,
  ORACLE_SERVICE,
  oracleEZConnect,
  oracleJDBCURL,
  protocolName,
  psqlCommand,
  redisCommand,
  sqlcmdCommand,
  sqlServerConnectionString,
  TOKEN_TTLS,
  useDatabaseTargets,
  useDatabaseTokens,
  useNewDatabaseToken,
  useRevokeDatabaseToken,
  type DatabaseTargets,
  type DatabaseToken,
} from '../lib/databases';
import { useDateFormat, useT } from '../lib/i18n';
import type { Key } from '../lib/messages';
import { useSession } from '../lib/session';
import { notMember, terminalLink } from '../lib/targets';
import { isSQLProtocol } from '../lib/workbench';

/** The native client of a token's protocol, its command, and how it takes the token. */
function clientOf(token: DatabaseToken, host: string, database: string): { client: string; command: string; hint: Key } {
  switch (token.protocol) {
    case 'mysql':
      return { client: 'mysql', command: mysqlCommand(token, host, database), hint: 'db.mysqlHint' };
    case 'redis':
      return { client: 'redis-cli', command: redisCommand(token, host, database), hint: 'db.redisHint' };
    case 'mongodb':
      return { client: 'mongosh', command: mongoshCommand(token, host, database), hint: 'db.mongoHint' };
    case 'sqlserver':
      return { client: 'sqlcmd', command: sqlcmdCommand(token, host, database), hint: 'db.sqlserverHint' };
  }
  return { client: 'psql', command: psqlCommand(token, host, database || 'postgres'), hint: 'db.psqlHint' };
}

/** Saves text as a file of the user's. */
function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/yaml' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

/** A cluster's token just issued, inside a kubeconfig to download (ADR-0072). */
function IssuedCluster({ token, onClose }: { token: DatabaseToken; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const name = kubeconfigName(token);
  const config = kubeconfig(token, gatewayHost(token));
  const command = kubectlCommand(token);
  return (
    <section className="db-issued pad" aria-label={t('db.issued')}>
      <p className="callout" role="status">
        {t('db.once', { time: fmt.dateTime(token.expires_at) })}
      </p>
      <div className="actions">
        <button type="button" className="btn pri" onClick={() => { download(name, config); }}>
          {t('db.kubeDownload')}
        </button>
        <CopyButton text={config} label={t('db.copyOf', { what: t('db.kubeconfig') })} />
      </div>
      <div className="db-row">
        <span className="d">kubectl</span>
        <code className="wrap-any">{command}</code>
        <CopyButton text={command} label={t('db.copyOf', { what: 'kubectl' })} />
      </div>
      <p className="f">{t('db.kubeHint')}</p>
      <div className="actions">
        <button type="button" className="btn" onClick={onClose}>
          {t('db.done')}
        </button>
      </div>
    </section>
  );
}

/** The token just issued: what a client needs, the secret shown this once. */
export function Issued({ token, onClose }: { token: DatabaseToken; onClose: () => void }) {
  if (token.protocol === 'kubernetes') return <IssuedCluster token={token} onClose={onClose} />;
  if (token.protocol === 'oracle') return <IssuedOracle token={token} onClose={onClose} />;
  return <IssuedDatabase token={token} onClose={onClose} />;
}

/** An Oracle token just issued (ADR-0110): the service name routes, the token is the password. */
function IssuedOracle({ token, onClose }: { token: DatabaseToken; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const host = gatewayHost(token);
  const secret = token.token ?? '';
  const rows: [string, string][] = [
    [t('db.host'), host],
    [t('db.port'), String(token.gateway.port)],
    [t('db.oracleService'), token.oracle?.service_name ?? ''],
    [t('db.user'), token.user_name],
    ['EZConnect', oracleEZConnect(token, host)],
    ['JDBC', oracleJDBCURL(token, host)],
  ];
  return (
    <section className="db-issued pad" aria-label={t('db.issued')}>
      <p className="callout" role="status">
        {t('db.once', { time: fmt.dateTime(token.expires_at) })}
      </p>
      <div className="kv db-kv">
        {rows.map(([k, v]) => (
          <div className="db-row" key={k}>
            <span className="d">{k}</span>
            <code className="wrap-any">{v}</code>
            <CopyButton text={v} label={t('db.copyOf', { what: k })} />
          </div>
        ))}
        <div className="db-row secret">
          <span className="d">{t('db.password')}</span>
          <code className="wrap-any" aria-label={t('db.password')}>
            {secret}
          </code>
          <CopyButton text={secret} label={t('db.copyOf', { what: t('db.password') })} />
        </div>
      </div>
      <p className="f">{t('db.oracleHint', { service: token.oracle?.database_service ?? '' })}</p>
      <div className="actions">
        <button type="button" className="btn" onClick={onClose}>
          {t('db.done')}
        </button>
      </div>
    </section>
  );
}

/** A database's token just issued: what a client needs, the secret shown this once. */
function IssuedDatabase({ token, onClose }: { token: DatabaseToken; onClose: () => void }) {
  const t = useT();
  const fmt = useDateFormat();
  const protocol = token.protocol;
  const [database, setDatabase] = useState(protocol === 'postgresql' ? 'postgres' : '');
  const host = gatewayHost(token);
  const secret = token.token ?? '';
  const base = database.trim();
  const { client, command, hint } = clientOf(token, host, base);
  const rows: [string, string][] = [
    [t('db.host'), host],
    [t('db.port'), String(token.gateway.port)],
    [t('db.user'), token.user_name],
  ];
  const uri =
    protocol === 'mongodb' ? mongoURI(token, host, base) : protocol === 'sqlserver' ? sqlServerConnectionString(token, host, base) : undefined;
  return (
    <section className="db-issued pad" aria-label={t('db.issued')}>
      <p className="callout" role="status">
        {t('db.once', { time: fmt.dateTime(token.expires_at) })}
      </p>
      <div className="kv db-kv">
        {rows.map(([k, v]) => (
          <div className="db-row" key={k}>
            <span className="d">{k}</span>
            <code className="wrap-any">{v}</code>
            <CopyButton text={v} label={t('db.copyOf', { what: k })} />
          </div>
        ))}
        <div className="db-row secret">
          <span className="d">{t('db.password')}</span>
          <code className="wrap-any" aria-label={t('db.password')}>
            {secret}
          </code>
          <CopyButton text={secret} label={t('db.copyOf', { what: t('db.password') })} />
        </div>
      </div>
      <label className="db-base">
        <span className="d">{t(protocol === 'redis' ? 'db.redisDatabase' : 'db.database')}</span>
        <input
          className="box"
          value={database}
          maxLength={64}
          inputMode={protocol === 'redis' ? 'numeric' : undefined}
          placeholder={protocol === 'redis' ? '0' : undefined}
          onChange={(e) => { setDatabase(e.target.value); }}
        />
      </label>
      <div className="db-row">
        <span className="d">{client}</span>
        <code className="wrap-any">{command}</code>
        <CopyButton text={command} label={t('db.copyOf', { what: client })} />
      </div>
      {uri !== undefined && (
        <div className="db-row">
          <span className="d">{t('db.uri')}</span>
          <code className="wrap-any">{uri}</code>
          <CopyButton text={uri} label={t('db.copyOf', { what: t('db.uri') })} />
        </div>
      )}
      <p className="f">{t(hint)}</p>
      <div className="actions">
        <button type="button" className="btn" onClick={onClose}>
          {t('db.done')}
        </button>
      </div>
    </section>
  );
}

/** The databases the user may open, each account with a button that issues a token. */
function Targets({ org, data }: { org: string; data: DatabaseTargets }) {
  const t = useT();
  const [q, setQ] = useState('');
  const [ttl, setTTL] = useState<number>(480);
  const issue = useNewDatabaseToken(org);
  // An Oracle token names the database's service: asked before it is issued.
  const [oracle, setOracle] = useState<{ asset: string; account: string } | null>(null);
  const [service, setService] = useState('');
  const needle = q.trim().toLowerCase();
  const rows = data.assets
    .flatMap((asset) => asset.accounts.filter((c) => c.actions.includes('connect')).map((account) => ({ asset, account })))
    .filter(({ asset, account }) => !needle || asset.name.toLowerCase().includes(needle) || asset.address.toLowerCase().includes(needle) || account.username.toLowerCase().includes(needle))
    .sort((a, b) => a.asset.name.localeCompare(b.asset.name) || a.asset.protocol.localeCompare(b.asset.protocol) || a.account.username.localeCompare(b.account.username));
  return (
    <>
      {issue.data ? (
        <Issued token={issue.data} onClose={() => { issue.reset(); }} />
      ) : (
        issue.isError && (
          <div className="pad">
            <ErrorLine error={issue.error} />
          </div>
        )
      )}
      {oracle && (
        <form
          className="pad db-oracle"
          aria-label={t('db.oracleFor', { account: oracle.account, asset: oracle.asset })}
          onSubmit={(e) => {
            e.preventDefault();
            issue.mutate(
              { asset: oracle.asset, account: oracle.account, ttl_minutes: ttl, oracle_service: service.trim() },
              { onSuccess: () => { setOracle(null); } },
            );
          }}
        >
          <p className="f">{t('db.oracleFor', { account: oracle.account, asset: oracle.asset })}</p>
          <label className="db-base">
            <span className="d">{t('db.oracleDatabaseService')}</span>
            <input
              className="box"
              value={service}
              maxLength={128}
              placeholder="FREEPDB1"
              required
              autoFocus
              onChange={(e) => { setService(e.target.value); }}
            />
          </label>
          <p className="f">{t('db.oracleServiceHint')}</p>
          <div className="actions">
            <button type="submit" className="btn pri" disabled={issue.isPending || !ORACLE_SERVICE.test(service.trim())}>
              {t('db.issue')}
            </button>
            <button type="button" className="btn" onClick={() => { setOracle(null); }}>
              {t('common.cancel')}
            </button>
          </div>
        </form>
      )}
      <h2 className="sec pad">{t('db.targets')}</h2>
      <div className="pad db-tools">
        <input className="box" value={q} onChange={(e) => { setQ(e.target.value); }} placeholder={t('db.filter')} aria-label={t('db.filterLabel')} maxLength={200} />
        <label>
          <span className="d">{t('db.validity')} </span>
          <select className="box" value={ttl} onChange={(e) => { setTTL(Number(e.target.value)); }}>
            {TOKEN_TTLS.map((m) => (
              <option key={m} value={m}>
                {t('db.hours', { n: m / 60 })}
              </option>
            ))}
          </select>
        </label>
      </div>
      {data.assets.length === 0 ? (
        <p className="d pad">{t('db.none')}</p>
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
                  <td className="d">{protocolName(asset.protocol)}</td>
                  <td className="d num">{asset.ssh_port}</td>
                  <td>{account.username}</td>
                  <td className="num db-acts">
                    {isSQLProtocol(asset.protocol) && (
                      <a
                        className="btn"
                        href={terminalLink(asset.name, account.username, 'sql')}
                        target="_blank"
                        rel="noopener"
                        aria-label={t('wb.openFor', { account: account.username, asset: asset.name })}
                      >
                        {t('db.workbench')}
                      </a>
                    )}
                    {isSQLProtocol(asset.protocol) && (
                      <a
                        className="btn"
                        href={terminalLink(asset.name, account.username, 'sql', 'gui')}
                        target="_blank"
                        rel="noopener"
                        aria-label={t('wb.openGuiFor', { account: account.username, asset: asset.name })}
                      >
                        {t('db.workbenchGui')}
                      </a>
                    )}
                    {hasToken(asset.protocol) && (
                      <button
                        type="button"
                        className="btn pri"
                        disabled={issue.isPending}
                        aria-label={t('db.issueFor', { account: account.username, asset: asset.name })}
                        onClick={() => {
                          if (asset.protocol === 'oracle') {
                            issue.reset();
                            setOracle({ asset: asset.name, account: account.username });
                          } else {
                            issue.mutate({ asset: asset.name, account: account.username, ttl_minutes: ttl });
                          }
                        }}
                      >
                        {t('db.issue')}
                      </button>
                    )}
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
      {data.truncated && <p className="f pad">{t('trm.truncated')}</p>}
    </>
  );
}

/** The caller's tokens that have not expired, each revocable until then. */
function Tokens({ org }: { org: string }) {
  const t = useT();
  const fmt = useDateFormat();
  const tokens = useDatabaseTokens(org);
  const revoke = useRevokeDatabaseToken(org);
  return (
    <>
      <h2 className="sec pad pad-top">{t('db.tokens')}</h2>
      {revoke.isError && (
        <div className="pad">
          <ErrorLine error={revoke.error} />
        </div>
      )}
      {tokens.isPending ? (
        <Loading />
      ) : tokens.isError ? (
        <div className="pad">
          <ErrorLine error={tokens.error} />
        </div>
      ) : tokens.data.items.length === 0 ? (
        <p className="d pad">{t('db.noTokens')}</p>
      ) : (
        <div className="wrap">
          <table>
            <thead>
              <tr>
                <th>{t('trm.asset')}</th>
                <th>{t('db.account')}</th>
                <th>{t('db.protocol')}</th>
                <th>{t('db.created')}</th>
                <th>{t('db.expires')}</th>
                <th>{t('db.lastUsed')}</th>
                <th aria-label={t('acc.actions')} />
              </tr>
            </thead>
            <tbody>
              {tokens.data.items.map((k) => (
                <tr key={k.id}>
                  <td className="b">{k.asset_name}</td>
                  <td>{k.account_username}</td>
                  <td className="d">{protocolName(k.protocol)}</td>
                  <td className="d">{fmt.dateTime(k.created_at)}</td>
                  <td className="d">{fmt.dateTime(k.expires_at)}</td>
                  <td className="d">{k.last_used_at ? fmt.dateTime(k.last_used_at) : '—'}</td>
                  <td className="num">
                    {k.revoked_at ? (
                      <span className="f">{t('db.revoked')}</span>
                    ) : (
                      <DeleteButton
                        label={t('db.revoke')}
                        confirm={t('db.revokeConfirm')}
                        busy={revoke.isPending}
                        onDelete={() => { revoke.mutate(k.id); }}
                      />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

/**
 * Databases (ADR-0032, ADR-0033, ADR-0060, ADR-0064, ADR-0065) and clusters (ADR-0072): the PostgreSQL, MySQL, MariaDB,
 * Redis, Valkey, MongoDB, SQL Server and Kubernetes accounts the user may open with a native client, a connection token
 * for one of them (the client's password or a kubeconfig, shown once), and the user's tokens, which they may revoke.
 */
export function DatabasesPage() {
  const t = useT();
  const { org } = useSession();
  const targets = useDatabaseTargets(org?.id ?? '');
  return (
    <div className="db">
      <div className="head">
        <h1>{t('db.title')}</h1>
        <span className="d">{t('db.hint')}</span>
      </div>
      {!org ? (
        <p className="d pad">{t('home.noOrg')}</p>
      ) : (
        <>
          {targets.isError ? (
            <div className="pad">{notMember(targets.error) ? <p className="d">{t('acc.notMember')}</p> : <ErrorLine error={targets.error} />}</div>
          ) : targets.data === undefined ? (
            <Loading />
          ) : (
            <Targets key={org.id} org={org.id} data={targets.data} />
          )}
          {!(targets.isError && notMember(targets.error)) && <Tokens key={`t-${org.id}`} org={org.id} />}
        </>
      )}
    </div>
  );
}
