// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import type { Asset } from './inventory';

/** The authority of a database's client certificates (ADR-0091). */
export interface ClientCA {
  certificate: string;
  sha256: string;
  not_after: string;
  created?: boolean;
}

/** The protocols whose servers take client certificates (ADR-0090). */
export const CERTIFICATE_PROTOCOLS = ['postgresql', 'mysql', 'mongodb', 'redis'] as const;
export type CertificateProtocol = (typeof CERTIFICATE_PROTOCOLS)[number];

export function takesCertificates(asset: Asset): boolean {
  return asset.protocols.some((p) => (CERTIFICATE_PROTOCOLS as readonly string[]).includes(p.name));
}

/** A file name from the asset's name. */
export function caFileName(asset: string): string {
  const base = asset.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'database';
  return `bastionos-${base}-ca.pem`;
}

/** s as a value of a distinguished name in RFC 4514's form, which PostgreSQL's clientname=DN and MongoDB show. */
export function dnValue(s: string): string {
  return s
    .replace(/[\\,+"<>;=]/g, (c) => `\\${c}`)
    .replace(/^[ #]/, (c) => `\\${c}`)
    .replace(/ $/, '\\ ');
}

/** s as a MySQL string literal, quotes and backslashes doubled. */
export function mysqlString(s: string): string {
  return `'${s.replace(/\\/g, '\\\\').replace(/'/g, "''")}'`;
}

/** s as a quoted token of pg_hba.conf or pg_ident.conf; they cannot quote a double quote (see pgQuotable). */
function pgToken(s: string): string {
  return `"${s}"`;
}

function pgQuotable(s: string): boolean {
  return !s.includes('"');
}

/**
 * What to set on the server, per protocol: trust the authority, and
 * require the subject of each certificate account, organization included
 * (PT-07). The users default to a placeholder. Each user name is written
 * in each file's grammar.
 */
export function serverSetup(protocol: CertificateProtocol, file: string, org: string, users: string[]): string {
  const placeholder = users.length === 0;
  const us = placeholder ? ['<user>'] : users;
  // MySQL compares the subject as OpenSSL prints it on one line.
  const subject = (u: string) => `/O=BastionOS/CN=${u}/serialNumber=${org}`;
  const dn = (u: string) => `serialNumber=${org},CN=${placeholder ? u : dnValue(u)},O=BastionOS`;
  switch (protocol) {
    case 'postgresql': {
      const unquotable = us.filter((u) => !pgQuotable(u));
      const pg = us.filter(pgQuotable);
      return [
        '# postgresql.conf',
        'ssl = on',
        `ssl_ca_file = '${file}'`,
        '',
        '# pg_hba.conf, above the other lines for these users',
        ...pg.map((u) => `hostssl all ${placeholder ? u : pgToken(u)} all cert clientname=DN map=bastionos`),
        '',
        '# pg_ident.conf',
        ...(placeholder
          ? [`bastionos "/^serialNumber=${org},CN=([^,]+),O=BastionOS$" \\1`]
          : pg.map((u) => `bastionos ${pgToken(dn(u))} ${pgToken(u)}`)),
        ...unquotable.map((u) => `# ${JSON.stringify(u)}: a name with a double quote cannot be written in these files`),
        '',
        '-- then, as a superuser:',
        'SELECT pg_reload_conf();',
      ].join('\n');
    }
    case 'mysql': {
      const user = (u: string) => (placeholder ? `'${u}'` : mysqlString(u));
      return [
        '-- MySQL 8, as an administrator:',
        `SET PERSIST ssl_ca = '/etc/mysql/${file}';`,
        'ALTER INSTANCE RELOAD TLS;',
        '-- MariaDB: ssl_ca in the [mysqld] section of my.cnf, then FLUSH SSL;',
        '',
        ...us.map((u) => `CREATE USER ${user(u)}@'%' REQUIRE SUBJECT ${mysqlString(subject(u))};`),
        '-- then grant what each account needs, for example:',
        ...us.map((u) => `GRANT SELECT ON app.* TO ${user(u)}@'%';`),
      ].join('\n');
    }
    case 'mongodb':
      return [
        '# mongod.conf',
        'net:',
        '  tls:',
        '    mode: requireTLS',
        `    CAFile: /etc/mongodb/${file}`,
        'security:',
        '  authorization: enabled',
        '',
        '// then, in mongosh, as an administrator (roles as each account needs):',
        ...us.map(
          (u) =>
            `db.getSiblingDB("$external").runCommand({ createUser: ${JSON.stringify(dn(u))}, roles: [{ role: "read", db: "app" }] })`,
        ),
      ].join('\n');
    case 'redis':
      return [
        '# redis.conf or valkey.conf',
        `tls-ca-cert-file /etc/redis/${file}`,
        'tls-auth-clients yes',
        '',
        '# the account\'s password still signs in: set it on the account',
      ].join('\n');
  }
}

