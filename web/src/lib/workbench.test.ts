// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { asTSV, clientUser, isSQLProtocol, parseMessage, remember, statementAt, workbenchURL } from './workbench';

describe('sql workbench', () => {
  it('opens the SQL protocols only', () => {
    expect(['postgresql', 'mysql', 'sqlserver', 'oracle'].every(isSQLProtocol)).toBe(true);
    expect(isSQLProtocol('redis')).toBe(false);
    expect(isSQLProtocol('mongodb')).toBe(false);
    expect(isSQLProtocol(null)).toBe(false);
  });

  it('names the socket and the client user', () => {
    expect(workbenchURL({ protocol: 'https:', host: 'bastion.example:8443' })).toBe('wss://bastion.example:8443/sql/ws');
    expect(workbenchURL({ protocol: 'http:', host: 'localhost:8081' })).toBe('ws://localhost:8081/sql/ws');
    expect(clientUser('alice', 'app_ro', 'pg-prod')).toBe('alice#app_ro@pg-prod');
  });

  it('runs the selection when there is one, the whole text otherwise', () => {
    const text = 'SELECT 1;\nSELECT 2;\n';
    expect(statementAt(text, 0, 0)).toBe('SELECT 1;\nSELECT 2;');
    expect(statementAt(text, 10, 19)).toBe('SELECT 2;');
    expect(statementAt(text, 19, 10)).toBe('SELECT 2;');
    // A selection of blanks runs the text.
    expect(statementAt(text, 9, 10)).toBe('SELECT 1;\nSELECT 2;');
  });

  it('keeps the newest queries first, once each', () => {
    let h: string[] = [];
    h = remember(h, 'a');
    h = remember(h, 'b');
    h = remember(h, 'a');
    expect(h).toEqual(['a', 'b']);
    expect(remember(['1', '2', '3'], '4', 3)).toEqual(['4', '1', '2']);
  });

  it('reads only the messages of the workbench', () => {
    expect(parseMessage('{"type":"ready","protocol":"mysql"}')).toEqual({ type: 'ready', protocol: 'mysql' });
    expect(parseMessage('{"type":"result","id":1,"results":[]}')).toMatchObject({ type: 'result', id: 1 });
    expect(parseMessage('{"type":"result","id":1}')).toBeNull();
    expect(parseMessage('{"type":"error"}')).toBeNull();
    expect(parseMessage('{"type":"closed","reason":"session_ended"}')).toMatchObject({ reason: 'session_ended' });
    expect(parseMessage('not json')).toBeNull();
  });

  it('copies a result as tab-separated text', () => {
    expect(asTSV({ columns: ['a', 'b'], rows: [['1', null], ['x\ty', 'z\nw']], row_count: 2 })).toBe('a\tb\n1\t\nx y\tz w');
  });
});
