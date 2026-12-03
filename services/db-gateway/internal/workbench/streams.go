// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"context"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	mssql "github.com/microsoft/go-mssqldb"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// The exporting side of the sessions (ADR-0093).

func (s *pgSession) protocol() string      { return PostgreSQL }
func (s *pgSession) grant() *dbcore.Grant  { return s.d.grant() }
func (s *sqlSession) protocol() string     { return s.proto }
func (s *sqlSession) grant() *dbcore.Grant { return s.d.grant() }
func (s *oraSession) protocol() string     { return Oracle }
func (s *oraSession) grant() *dbcore.Grant { return &s.g }
func (s *oraSession) stream(context.Context, string, func([]column) error, func([]any) error) error {
	return errExportUnsupported
}

// stream reads PostgreSQL's text values: a bytea is its hexadecimal
// text, which reads back as such.
func (s *pgSession) stream(ctx context.Context, query string, header func([]column) error, row func([]any) error) error {
	mr := s.conn.Exec(ctx, query)
	first := true
	var failed error
	for mr.NextResult() {
		rr := mr.ResultReader()
		if !first || failed != nil {
			_, _ = rr.Close()
			continue
		}
		first = false
		fields := rr.FieldDescriptions()
		cols := make([]column, len(fields))
		for i, f := range fields {
			cols[i] = column{Name: f.Name}
		}
		if err := header(cols); err != nil {
			failed = err
			_, _ = rr.Close()
			continue
		}
		for rr.NextRow() {
			raw := rr.Values()
			vals := make([]any, len(raw))
			for i, v := range raw {
				if v != nil {
					vals[i] = text(v)
				}
			}
			if err := row(vals); err != nil {
				failed = err
				break
			}
		}
		if _, err := rr.Close(); err != nil && failed == nil {
			failed = err
		}
	}
	if err := mr.Close(); err != nil && failed == nil {
		failed = err
	}
	return failed
}

// binaryTypes are the types whose values are bytes, by the drivers'
// names.
var binaryTypes = map[string]bool{
	"BINARY": true, "VARBINARY": true, "IMAGE": true, "BLOB": true, "TINYBLOB": true, "MEDIUMBLOB": true,
	"LONGBLOB": true, "BIT": true, "GEOMETRY": true,
}

func (s *sqlSession) stream(ctx context.Context, query string, header func([]column) error, row func([]any) error) error {
	rows, err := s.conn.QueryContext(ctx, query)
	if err != nil {
		s.check(err)
		return err
	}
	defer func() { _ = rows.Close() }()
	types, err := rows.ColumnTypes()
	if err != nil {
		s.check(err)
		return err
	}
	cols := make([]column, len(types))
	for i, t := range types {
		cols[i] = column{Name: t.Name(), Type: strings.ToUpper(t.DatabaseTypeName())}
	}
	if err := header(cols); err != nil {
		return err
	}
	raw := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range raw {
		ptrs[i] = &raw[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			s.check(err)
			return err
		}
		vals := make([]any, len(raw))
		for i, v := range raw {
			vals[i] = exportValue(v, cols[i].Type, s.proto == SQLServer)
		}
		if err := row(vals); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		s.check(err)
		return err
	}
	return nil
}

// exportValue is a database/sql value as an export writes it: text that
// reads back as the column's type, bytes for binary types.
func exportValue(v any, typ string, sqlServer bool) any {
	switch x := v.(type) {
	case nil:
		return nil
	case []byte:
		switch {
		case typ == "UNIQUEIDENTIFIER" && len(x) == 16:
			var u mssql.UniqueIdentifier
			if u.Scan(x) == nil {
				return u.String()
			}
		case binaryTypes[typ] || !utf8.Valid(x):
			return append([]byte{}, x...)
		}
		return string(x)
	case string:
		return x
	case time.Time:
		switch typ {
		case "DATE":
			return x.Format("2006-01-02")
		case "TIME":
			return x.Format("15:04:05.9999999")
		case "DATETIMEOFFSET":
			return x.Format("2006-01-02T15:04:05.9999999-07:00")
		case "SMALLDATETIME":
			return x.Format("2006-01-02T15:04:05")
		case "DATETIME":
			return x.Format("2006-01-02T15:04:05.999")
		}
		if sqlServer {
			return x.Format("2006-01-02T15:04:05.9999999")
		}
		return x.Format("2006-01-02 15:04:05.999999")
	case bool:
		if x {
			return "1"
		}
		return "0"
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	}
	if t := show(v); t != nil {
		return *t
	}
	return nil
}
