// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, type Schemas } from './http';
import { shellWord, type MyTargets } from './targets';

/*
 * Native database clients (ADR-0032, ADR-0033, ADR-0060, ADR-0064,
 * ADR-0065) and Kubernetes clients (ADR-0072): the databases and clusters
 * the user may open, PostgreSQL, MySQL, MariaDB, Redis, Valkey, MongoDB,
 * SQL Server and Kubernetes, and the connection tokens a client gives as
 * its password, or kubectl as its bearer token, to the database gateway.
 */

export type DatabaseToken = Schemas['DatabaseToken'];

/** Validities offered for a token, in minutes. */
export const TOKEN_TTLS = [60, 480, 1440] as const;

/** Protocols of the database gateway; MariaDB speaks mysql, Valkey redis. */
export const DB_PROTOCOLS = ['postgresql', 'mysql', 'redis', 'mongodb', 'sqlserver', 'oracle', 'kubernetes'] as const;

/**
 * Whether a native client reaches protocol p with a token: all of them,
 * Oracle by its thin clients since ADR-0110.
 */
export function hasToken(p: string): boolean {
  return (DB_PROTOCOLS as readonly string[]).includes(p);
}

/** The service names an Oracle token may reach: as the control plane checks them. */
export const ORACLE_SERVICE = /^[A-Za-z0-9][A-Za-z0-9_.$#-]{0,127}$/;
export type DatabaseProtocol = (typeof DB_PROTOCOLS)[number];

/** An asset the caller may open, with the protocol it is reached by. */
export type DatabaseAsset = MyTargets['assets'][number] & { protocol: DatabaseProtocol };

export interface DatabaseTargets {
  assets: DatabaseAsset[];
  truncated: boolean;
}

/**
 * The database accounts the caller may open in org, as the gateway would
 * decide now: one list for every protocol, failing as soon as one fails.
 */
export function useDatabaseTargets(org: string) {
  return useQueries({
    queries: DB_PROTOCOLS.map((protocol) => ({
      queryKey: ['targets', org, protocol],
      queryFn: ({ signal }: { signal: AbortSignal }) => api<MyTargets>('GET', `/orgs/${org}/my-targets?protocol=${protocol}`, undefined, signal),
      enabled: org !== '',
    })),
    combine: (results) => {
      const failed = results.find((r) => r.isError);
      const all: DatabaseTargets = { assets: [], truncated: false };
      let complete = true;
      for (const [i, protocol] of DB_PROTOCOLS.entries()) {
        const list = results[i]?.data;
        if (list === undefined) {
          complete = false;
          break;
        }
        all.assets.push(...list.assets.map((a) => ({ ...a, protocol })));
        all.truncated ||= list.truncated;
      }
      return { isError: failed !== undefined, error: failed?.error ?? null, data: complete ? all : undefined };
    },
  });
}

/** The caller's tokens in org that have not expired, newest first. */
export function useDatabaseTokens(org: string) {
  return useQuery({
    queryKey: ['database-tokens', org],
    queryFn: ({ signal }) => api<Schemas['DatabaseTokenList']>('GET', `/orgs/${org}/database-tokens`, undefined, signal),
    enabled: org !== '',
  });
}

export function useNewDatabaseToken(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: Schemas['DatabaseTokenRequest']) => api<DatabaseToken>('POST', `/orgs/${org}/database-tokens`, body),
    // The token is a secret shown once: not kept in the mutation cache.
    gcTime: 0,
    onSettled: () => qc.invalidateQueries({ queryKey: ['database-tokens', org] }),
  });
}

export function useRevokeDatabaseToken(org: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api<undefined>('DELETE', `/orgs/${org}/database-tokens/${id}`),
    onSettled: () => qc.invalidateQueries({ queryKey: ['database-tokens', org] }),
  });
}

/** Where clients reach the gateway: its configured host, or the console's own. */
export function gatewayHost(t: DatabaseToken, here = window.location.hostname): string {
  return t.gateway.host ?? here;
}

/** A conninfo value, quoted when it holds anything but plain characters. */
function conninfoValue(v: string): string {
  return /^[A-Za-z0-9._#@-]+$/.test(v) ? v : `'${v.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

/** How a protocol is named to people. */
export function protocolName(p: string): string {
  switch (p) {
    case 'mysql':
      return 'MySQL / MariaDB';
    case 'postgresql':
      return 'PostgreSQL';
    case 'redis':
      return 'Redis / Valkey';
    case 'mongodb':
      return 'MongoDB';
    case 'sqlserver':
      return 'SQL Server';
    case 'oracle':
      return 'Oracle Database';
    case 'kubernetes':
      return 'Kubernetes';
  }
  return p;
}

/**
 * The redis-cli command for a token, quoted for a POSIX shell: TLS, the
 * user name, and --askpass so that the token is typed rather than left in
 * the shell's history. database is a database number, or empty.
 */
export function redisCommand(t: DatabaseToken, host: string, database = ''): string {
  const args = ['redis-cli', '--tls', '-h', shellWord(host), '-p', String(t.gateway.port), '--user', shellWord(t.user_name), '--askpass'];
  if (/^\d+$/.test(database) && database !== '0') args.push('-n', database);
  return args.join(' ');
}

/** A MongoDB database name a command may carry: anything else is left out. */
const MONGO_DATABASE = /^[A-Za-z0-9_-]{1,63}$/;

/**
 * The mongosh command for a token, quoted for a POSIX shell: TLS, PLAIN in
 * $external (the gateway's sign-in, ADR-0064), and no password, which
 * mongosh then asks for. database is the database to open, or empty.
 */
export function mongoshCommand(t: DatabaseToken, host: string, database = ''): string {
  const args = [
    'mongosh',
    '--tls',
    '--host',
    shellWord(host),
    '--port',
    String(t.gateway.port),
    '--authenticationMechanism',
    'PLAIN',
    '--authenticationDatabase',
    "'$external'",
    '--username',
    shellWord(t.user_name),
  ];
  if (MONGO_DATABASE.test(database)) args.push(database);
  return args.join(' ');
}

/**
 * The connection string for a token, without the password, for a tool
 * such as Compass or a driver: the token is given as its password.
 */
export function mongoURI(t: DatabaseToken, host: string, database = ''): string {
  const h = host.includes(':') ? `[${host}]` : host;
  const db = MONGO_DATABASE.test(database) ? database : '';
  return `mongodb://${encodeURIComponent(t.user_name)}@${h}:${String(t.gateway.port)}/${db}?tls=true&authMechanism=PLAIN&authSource=%24external`;
}

/** host,port as SQL Server clients name a server, IPv6 in brackets. */
function sqlServerAddress(t: DatabaseToken, host: string): string {
  return `${host.includes(':') ? `[${host}]` : host},${String(t.gateway.port)}`;
}

/**
 * The sqlcmd command for a token, quoted for a POSIX shell; sqlcmd asks
 * for the password, or reads SQLCMDPASSWORD. The gateway encrypts the
 * whole connection whatever the client asks (ADR-0065).
 */
export function sqlcmdCommand(t: DatabaseToken, host: string, database = ''): string {
  const args = ['sqlcmd', '-S', shellWord(`tcp:${sqlServerAddress(t, host)}`), '-U', shellWord(t.user_name)];
  if (database !== '') args.push('-d', shellWord(database));
  return args.join(' ');
}

/** An ADO.NET value, in double quotes (doubled inside) when it holds a separator, a quote or a space. */
function adoValue(v: string): string {
  return /[;='"\s]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

/**
 * The connection string for a token, without the password, for a tool
 * such as SQL Server Management Studio or a driver.
 */
export function sqlServerConnectionString(t: DatabaseToken, host: string, database = ''): string {
  const parts = [`Server=tcp:${sqlServerAddress(t, host)}`, `User ID=${adoValue(t.user_name)}`, 'Encrypt=True'];
  if (database !== '') parts.splice(1, 0, `Database=${adoValue(database)}`);
  return parts.join(';');
}

/**
 * The mysql command for a token, quoted for a POSIX shell; mysql asks for
 * the password (the client of MariaDB takes --ssl instead of --ssl-mode).
 */
export function mysqlCommand(t: DatabaseToken, host: string, database = ''): string {
  const args = ['mysql', `--host=${shellWord(host)}`, `--port=${String(t.gateway.port)}`, `--user=${shellWord(t.user_name)}`, '--ssl-mode=REQUIRED', '--password'];
  if (database !== '') args.push(shellWord(database));
  return args.join(' ');
}

/**
 * The psql command for a token, quoted for a POSIX shell (names may hold
 * any character); psql asks for the password, or reads PGPASSWORD.
 */
export function psqlCommand(t: DatabaseToken, host: string, database = 'postgres'): string {
  const info = [
    `host=${conninfoValue(host)}`,
    `port=${String(t.gateway.port)}`,
    `user=${conninfoValue(t.user_name)}`,
    `dbname=${conninfoValue(database)}`,
    'sslmode=require',
  ].join(' ');
  return `psql ${shellWord(info)}`;
}

/** A YAML scalar: a JSON string is a double-quoted YAML one. */
function yamlString(v: string): string {
  return JSON.stringify(v);
}

/** The base64 of an ASCII text, such as a PEM certificate. */
function base64(text: string): string {
  return btoa(text);
}

/** The name of the kubeconfig file of a token. */
export function kubeconfigName(t: DatabaseToken): string {
  return `kubeconfig-${t.asset_name.replace(/[^A-Za-z0-9._-]/g, '_')}.yaml`;
}

/**
 * The kubeconfig of a token (ADR-0072): the gateway's address with the
 * path that names the account, the gateway's authority when the control
 * plane knows it, and the token as the user's bearer token.
 */
export function kubeconfig(t: DatabaseToken, host: string): string {
  const h = host.includes(':') ? `[${host}]` : host;
  const server = `https://${h}:${String(t.gateway.port)}/clusters/${encodeURIComponent(t.user_name)}`;
  const name = `bastionos-${t.asset_name}`;
  const ca = t.gateway.ca_certificate;
  const lines = [
    'apiVersion: v1',
    'kind: Config',
    'clusters:',
    `- name: ${yamlString(name)}`,
    '  cluster:',
    `    server: ${yamlString(server)}`,
    ...(ca ? [`    certificate-authority-data: ${base64(ca)}`] : []),
    'users:',
    `- name: ${yamlString(t.user_name)}`,
    '  user:',
    `    token: ${yamlString(t.token ?? '')}`,
    'contexts:',
    `- name: ${yamlString(name)}`,
    '  context:',
    `    cluster: ${yamlString(name)}`,
    `    user: ${yamlString(t.user_name)}`,
    `current-context: ${yamlString(name)}`,
    '',
  ];
  return lines.join('\n');
}

/** The kubectl command that uses a downloaded kubeconfig. */
export function kubectlCommand(t: DatabaseToken): string {
  return `kubectl --kubeconfig ${shellWord(kubeconfigName(t))} get pods`;
}

/**
 * The EZConnect address of an Oracle token (ADR-0110): TCPS to the
 * gateway, the service name that routes the connection.
 */
export function oracleEZConnect(t: DatabaseToken, host: string): string {
  const h = host.includes(':') ? `[${host}]` : host;
  return `tcps://${h}:${String(t.gateway.port)}/${t.oracle?.service_name ?? ''}`;
}

/** The JDBC thin URL of an Oracle token, for SQL Developer, DBeaver or a Java program. */
export function oracleJDBCURL(t: DatabaseToken, host: string): string {
  return `jdbc:oracle:thin:@${oracleEZConnect(t, host)}`;
}
