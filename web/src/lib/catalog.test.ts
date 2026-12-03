// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

import { BROWSE_MARK, countSQL, ident, literal, objectsSQL, pageSQL, starterSQL } from './catalog';

describe('catalog quoting', () => {
  const odd = `it's\\ "odd" \`x\` [y]`;
  it('quotes literals so a name from the catalog never ends the string', () => {
    expect(literal('postgresql', odd)).toBe(`E'it''s\\\\ "odd" \`x\` [y]'`);
    expect(literal('mysql', odd)).toBe(`'it''s\\\\ "odd" \`x\` [y]'`);
    expect(literal('sqlserver', odd)).toBe(`N'it''s\\ "odd" \`x\` [y]'`);
    expect(literal('oracle', odd)).toBe(`'it''s\\ "odd" \`x\` [y]'`);
  });
  it('quotes identifiers by each engine’s rule', () => {
    expect(ident('postgresql', odd)).toBe(`"it's\\ ""odd"" \`x\` [y]"`);
    expect(ident('oracle', 'A"B')).toBe('"A""B"');
    expect(ident('mysql', odd)).toBe('`it\'s\\ "odd" ``x`` [y]`');
    expect(ident('sqlserver', odd)).toBe(`[it's\\ "odd" \`x\` [y]]]`);
  });
  it('pages a table by each engine’s syntax, marked as the console’s', () => {
    expect(pageSQL('postgresql', 's', 't', 200, { column: 'c', desc: true })).toBe(`SELECT * FROM "s"."t" ORDER BY "c" DESC LIMIT 100 OFFSET 200${BROWSE_MARK}`);
    expect(pageSQL('mysql', 's', 't', 0)).toBe(`SELECT * FROM \`s\`.\`t\` LIMIT 100 OFFSET 0${BROWSE_MARK}`);
    expect(pageSQL('sqlserver', 's', 't', 0)).toBe(`SELECT * FROM [s].[t] ORDER BY (SELECT NULL) OFFSET 0 ROWS FETCH NEXT 100 ROWS ONLY${BROWSE_MARK}`);
    expect(pageSQL('oracle', 'S', 'T', -5, { column: 'ID', desc: false })).toBe(`SELECT * FROM "S"."T" ORDER BY "ID" OFFSET 0 ROWS FETCH NEXT 100 ROWS ONLY${BROWSE_MARK}`);
    expect(countSQL('mysql', 's', 't')).toBe(`SELECT COUNT(*) FROM \`s\`.\`t\`${BROWSE_MARK}`);
  });
  it('ends every catalog query with the mark, after the statement', () => {
    for (const e of ['postgresql', 'mysql', 'sqlserver', 'oracle'] as const) {
      expect(objectsSQL(e, 'x').endsWith(BROWSE_MARK)).toBe(true);
      expect(objectsSQL(e, 'x').startsWith('SELECT ')).toBe(true);
    }
  });
  it('starts the editor with a bounded query', () => {
    expect(starterSQL('sqlserver', 'dbo', 't')).toBe('SELECT TOP (100) * FROM [dbo].[t];');
    expect(starterSQL('oracle', 'APP', 'T')).toBe('SELECT * FROM "APP"."T" FETCH FIRST 100 ROWS ONLY');
  });
});
