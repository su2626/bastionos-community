// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { describe, expect, it } from 'vitest';
import { dnValue, mysqlString, serverSetup } from './clientca';

const org = '01a20055-0000-7000-8000-00000000a0a0';

describe('serverSetup', () => {
  it('writes each user name in each grammar', () => {
    const users = ["o'rei,lly\\x"];
    const pg = serverSetup('postgresql', 'ca.pem', org, users);
    expect(pg).toContain(`hostssl all "o'rei,lly\\x" all cert clientname=DN map=bastionos`);
    expect(pg).toContain(`bastionos "serialNumber=${org},CN=o'rei\\,lly\\\\x,O=BastionOS" "o'rei,lly\\x"`);
    const my = serverSetup('mysql', 'ca.pem', org, users);
    expect(my).toContain(`CREATE USER 'o''rei,lly\\\\x'@'%' REQUIRE SUBJECT '/O=BastionOS/CN=o''rei,lly\\\\x/serialNumber=${org}';`);
    expect(my).toContain(`GRANT SELECT ON app.* TO 'o''rei,lly\\\\x'@'%';`);
    const mongo = serverSetup('mongodb', 'ca.pem', org, ['a"b']);
    expect(mongo).toContain(`createUser: "serialNumber=${org},CN=a\\\\\\"b,O=BastionOS"`);
  });

  it('says when PostgreSQL cannot hold a name', () => {
    const pg = serverSetup('postgresql', 'ca.pem', org, ['a"b', 'ok']);
    expect(pg).not.toContain('all "a"b"');
    expect(pg).toContain('"a\\"b": a name with a double quote cannot be written');
    expect(pg).toContain('hostssl all "ok" all');
  });

  it('keeps a placeholder when there is no account', () => {
    expect(serverSetup('postgresql', 'ca.pem', org, [])).toContain(`bastionos "/^serialNumber=${org},CN=([^,]+),O=BastionOS$" \\1`);
    expect(serverSetup('mongodb', 'ca.pem', org, [])).toContain(`CN=<user>,`);
  });
});

describe('escaping', () => {
  it('escapes distinguished name values and MySQL strings', () => {
    expect(dnValue('#a, b+c ')).toBe('\\#a\\, b\\+c\\ ');
    expect(mysqlString("it's\\")).toBe("'it''s\\\\'");
  });
});
