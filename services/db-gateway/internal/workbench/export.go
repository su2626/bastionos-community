// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

// Exports (ADR-0093): the browser asks for tables, the gateway reads them
// through the session, so the command policies decide each statement and
// the statements are recorded, writes them as a file (SQL, CSV, or a zip
// of CSV files), streams the file to the browser and reports it to the
// control plane with its size and SHA-256. Only a connection whose grant
// has the export action exports.

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/google/uuid"

	"github.com/su2626/bastionos/libs/go/platform/datamask"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// ActionExport is the action of a grant that lets the workbench export.
const ActionExport = "export"

// Formats of an export.
const (
	FormatSQL = "sql"
	FormatCSV = "csv"
)

// DefaultExportMax is the most bytes of one export, as the browser gets it.
const DefaultExportMax = 256 << 20

const (
	maxExportObjects = 2000
	maxName          = 128
	// exportChunk is the most bytes of the file one message carries.
	exportChunk = 192 << 10
	// sqlBatch is the most rows of one INSERT.
	sqlBatch = 100
)

// TransferReporter reports exports, and statements a masking policy
// refused before they reached the server, to the control plane
// (dbcore.HTTPControlPlane).
type TransferReporter interface {
	Transfers(ctx context.Context, g dbcore.Grant, items []dbcore.TransferItem) error
	Commands(ctx context.Context, g dbcore.Grant, items []dbcore.CommandItem) error
}

// exportObject is a table to export.
type exportObject struct {
	Schema string `json:"schema"`
	Table  string `json:"table"`
}

// column is a column of a streamed result: its name and, from the
// driver, its type's name in upper case ("" when the driver gives none).
type column struct {
	Name string
	Type string
}

// A streamed value is nil (NULL), a string, or binary ([]byte).

// Errors of an export, with the code the browser is told.
var (
	errExportDenied      = errors.New("the connection's access does not include exports")
	errExportTooLarge    = errors.New("the export is larger than the gateway allows")
	errExportUnsupported = errors.New("this database does not export from the workbench")
	errExportInvalid     = errors.New("nothing to export")
)

func exportCode(err error, cancelled bool) string {
	switch {
	case errors.Is(err, errExportDenied):
		return "EXPORT_DENIED"
	case errors.Is(err, errExportTooLarge):
		return "EXPORT_TOO_LARGE"
	case errors.Is(err, errExportUnsupported):
		return "EXPORT_UNSUPPORTED"
	case errors.Is(err, errExportInvalid):
		return "BAD_REQUEST"
	case cancelled:
		return "CANCELLED"
	}
	return "SQL_ERROR"
}

func validName(s string, required bool) bool {
	if s == "" {
		return !required
	}
	return len(s) <= maxName && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

// validExport checks what the browser asked for: tables, or the rows of
// one query (as CSV only).
func validExport(m message) bool {
	if m.SQL != "" {
		return m.Format == FormatCSV && len(m.Objects) == 0 && validName(m.Database, false) && exportQuery(m.SQL) != "" &&
			utf8.ValidString(m.SQL) && !strings.ContainsRune(m.SQL, 0)
	}
	if (m.Format != FormatSQL && m.Format != FormatCSV) || len(m.Objects) == 0 || len(m.Objects) > maxExportObjects ||
		!validName(m.Database, false) {
		return false
	}
	seen := map[exportObject]bool{}
	for _, o := range m.Objects {
		if !validName(o.Schema, false) || !validName(o.Table, true) || seen[o] {
			return false
		}
		seen[o] = true
	}
	return true
}

// exportQuery is the query of an export of a query's rows: without its
// final semicolons, so that the mark can follow it.
func exportQuery(sql string) string {
	return strings.TrimRight(strings.TrimSpace(sql), "; \t\r\n")
}

// queryShown is how much of a query names its export in the records (the
// statement records keep all of it).
const queryShown = 200

// exportPath names what was exported, for the record.
func exportPath(m message) string {
	var what string
	schemas := map[string]bool{}
	for _, o := range m.Objects {
		schemas[o.Schema] = true
	}
	switch {
	case m.SQL != "":
		// m.SQL is redacted by the caller (redactQuery): the path goes to
		// the records as is.
		q := strings.Join(strings.Fields(exportQuery(m.SQL)), " ")
		if r := []rune(q); len(r) > queryShown {
			q = string(r[:queryShown]) + "…"
		}
		what = "query: " + q
	case len(m.Objects) == 1:
		what = qualifiedName(m.Objects[0])
	case len(schemas) == 1:
		what = fmt.Sprintf("%s (%d tables)", m.Objects[0].Schema, len(m.Objects))
	default:
		what = fmt.Sprintf("%d tables", len(m.Objects))
	}
	if m.Database != "" {
		what = m.Database + ": " + what
	}
	return what + " [" + m.Format + "]"
}

func qualifiedName(o exportObject) string {
	if o.Schema == "" {
		return o.Table
	}
	return o.Schema + "." + o.Table
}

// fileName is the name offered to the browser.
func fileName(m message) string {
	parts := []string{}
	if m.Database != "" {
		parts = append(parts, m.Database)
	}
	switch {
	case m.SQL != "":
		parts = append(parts, "query")
	case len(m.Objects) == 1:
		parts = append(parts, qualifiedName(m.Objects[0]))
	default:
		o := m.Objects[0]
		if o.Schema != "" && !slices.ContainsFunc(m.Objects, func(x exportObject) bool { return x.Schema != o.Schema }) {
			parts = append(parts, o.Schema)
		}
	}
	base := safeFile(strings.Join(parts, "-"))
	if base == "" {
		base = "export"
	}
	ext := "." + m.Format
	if m.Format == FormatCSV && len(m.Objects) > 1 {
		ext = ".zip"
	}
	return base + ext
}

// safeFile keeps letters, digits, dots, dashes and underscores.
func safeFile(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "._")
}

// sink is what the browser receives: counted, hashed, bounded, and sent
// in chunks.
type sink struct {
	ctx   context.Context
	ws    *websocket.Conn
	id    int64
	max   int64
	n     int64
	h     hashWriter
	buf   []byte
	sendf func(ctx context.Context, ws *websocket.Conn, m message) error
}

type hashWriter interface {
	io.Writer
	Sum(b []byte) []byte
}

func (s *sink) Write(p []byte) (int, error) {
	if s.n+int64(len(p)) > s.max {
		return 0, errExportTooLarge
	}
	s.n += int64(len(p))
	_, _ = s.h.Write(p)
	s.buf = append(s.buf, p...)
	for len(s.buf) >= exportChunk {
		if err := s.flush(exportChunk); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (s *sink) flush(n int) error {
	if n == 0 {
		return nil
	}
	data := base64.StdEncoding.EncodeToString(s.buf[:n])
	s.buf = append(s.buf[:0], s.buf[n:]...)
	return s.sendf(s.ctx, s.ws, message{Type: "export_data", ID: s.id, Data: data})
}

func (s *sink) close() error { return s.flush(len(s.buf)) }

// export runs the export m asked for on db and reports it; it returns
// the message that ends it, for the caller to send once the session is free.
func (s *Server) export(ctx context.Context, ws *websocket.Conn, db session, mk *masker, m message, log *slog.Logger) message {
	began := time.Now()
	max := s.ExportMax
	if max == 0 {
		max = DefaultExportMax
	}
	g := db.grant()
	out := &sink{ctx: ctx, ws: ws, id: m.ID, max: max, h: sha256.New(), sendf: send}
	err := func() error {
		switch {
		case g == nil || max < 0:
			return errExportUnsupported
		case !slices.Contains(g.Actions, ActionExport):
			return errExportDenied
		}
		d, ok := dialects[db.protocol()]
		if !ok {
			return errExportUnsupported
		}
		if err := writeExport(ctx, db, d, mk, m, out); err != nil {
			return err
		}
		return out.close()
	}()
	cancelled := ctx.Err() != nil
	sum := hex.EncodeToString(out.h.Sum(nil))
	outcome := "ok"
	switch {
	case errors.Is(err, errExportDenied):
		outcome = "denied"
	case err != nil && cancelled:
		outcome = "interrupted"
	case err != nil:
		outcome = "failed"
	}
	if g != nil && !errors.Is(err, errExportUnsupported) {
		item := dbcore.TransferItem{ID: uuid.Must(uuid.NewV7()).String(), Channel: 1, Operation: "export", Path: exportPath(redactQuery(m, db.protocol())),
			Bytes: out.n, Outcome: outcome, StartedAt: began.UTC(), EndedAt: time.Now().UTC()}
		if err == nil {
			item.SHA256 = sum
		}
		s.report(context.WithoutCancel(ctx), *g, item, log)
	}
	elapsed := time.Since(began).Milliseconds()
	if err != nil {
		log.Info("sql workbench export not done", "outcome", outcome, "error", err.Error())
		msg := maskedQueryError(err, mk)
		switch {
		case errors.Is(err, errExportDenied), errors.Is(err, errExportTooLarge), errors.Is(err, errExportUnsupported), errors.Is(err, errExportInvalid):
			msg = err.Error()
		}
		return message{Type: "error", ID: m.ID, Code: exportCode(err, cancelled), Message: msg, ElapsedMS: elapsed}
	}
	log.Info("sql workbench export", "bytes", out.n)
	return message{Type: "exported", ID: m.ID, Name: fileName(m), Bytes: out.n, SHA256: sum, ElapsedMS: elapsed}
}

// report records an export, trying a few times.
func (s *Server) report(ctx context.Context, g dbcore.Grant, item dbcore.TransferItem, log *slog.Logger) {
	if s.CP == nil {
		log.Warn("sql workbench export not recorded: no control plane")
		return
	}
	var err error
	for i, d := range []time.Duration{0, time.Second, 3 * time.Second} {
		if i > 0 {
			time.Sleep(d)
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = s.CP.Transfers(rctx, g, []dbcore.TransferItem{item})
		cancel()
		if err == nil || !dbcore.Transient(err) {
			break
		}
	}
	if err != nil {
		log.Warn("sql workbench export not recorded", "connection_id", g.ID, "error", err.Error())
	}
}

// writeExport writes the tables of m to w in m's format.
func writeExport(ctx context.Context, db session, d dialect, mk *masker, m message, w io.Writer) error {
	switch {
	case m.SQL != "":
		// The query is the user's: the policies decide it as typed, and
		// its results are masked as the query's (ADR-0108).
		return writeCSV(ctx, db, exportQuery(m.SQL)+"\n"+browseMark, mk, m.SQL, w)
	case m.Format == FormatCSV && len(m.Objects) == 1:
		return writeCSV(ctx, db, "SELECT * FROM "+d.qualified(m.Objects[0])+browseMark, mk, "", w) // #nosec G202 -- a table name quoted by d.ident; the session's command policies decide the statement
	case m.Format == FormatCSV:
		z := zip.NewWriter(w)
		used := map[string]bool{}
		for _, o := range m.Objects {
			name := safeFile(qualifiedName(o))
			for i := 2; used[name] || name == ""; i++ {
				name = fmt.Sprintf("%s_%d", safeFile(qualifiedName(o)), i)
			}
			used[name] = true
			f, err := z.CreateHeader(&zip.FileHeader{Name: name + ".csv", Method: zip.Deflate, Modified: time.Now()})
			if err != nil {
				return err
			}
			if err := writeCSV(ctx, db, "SELECT * FROM "+d.qualified(o)+browseMark, mk, "", f); err != nil { // #nosec G202 -- a table name quoted by d.ident; the session's command policies decide the statement
				return err
			}
		}
		return z.Close()
	}
	return writeSQL(ctx, db, d, mk, m, w)
}

// writeCSV writes the rows of query (its first result): a header of the
// column names, then a line per row; NULL is an empty field, binary values
// are in hexadecimal. Values are masked by mk as the results of typed
// ("" for a query of named columns).
func writeCSV(ctx context.Context, db session, query string, mk *masker, typed string, w io.Writer) error {
	cw := csv.NewWriter(w)
	record := []string{}
	var plan []*datamask.Rule
	err := db.stream(ctx, query, func(cols []column) error {
		names := make([]string, len(cols))
		for i, c := range cols {
			names[i] = c.Name
		}
		plan = mk.plan(typed, names)
		// Column names are the query's or the table's, often someone
		// else's: neutralised like the cells (W3-WORKBENCH-01).
		header := make([]string, len(names))
		for i, n := range names {
			header[i] = csvCell(n)
		}
		return cw.Write(header)
	}, func(vals []any) error {
		maskValues(plan, vals)
		record = record[:0]
		for _, v := range vals {
			switch x := v.(type) {
			case nil:
				record = append(record, "")
			case []byte:
				record = append(record, csvCell(text(x)))
			case string:
				record = append(record, csvCell(x))
			}
		}
		if err := cw.Write(record); err != nil {
			return err
		}
		cw.Flush()
		return cw.Error()
	})
	if err != nil {
		return err
	}
	cw.Flush()
	return cw.Error()
}

// csvCell is v as a spreadsheet reads it literally (PT2-06): a text that
// starts like a formula (=, +, -, @, a tab or a carriage return) would be
// run by whoever opens the export, and the rows of a database are often
// written by others. It gets a leading quote, as the command history's
// export does; a number such as -5 or +3.2 is kept as it is.
func csvCell(v string) string {
	if v == "" || !strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return v
	}
	if v[0] == '+' || v[0] == '-' {
		if _, err := strconv.ParseFloat(v, 64); err == nil {
			return v
		}
	}
	return "'" + v
}

// browseMark ends each statement of an export, so that the records tell
// them from typed ones (as the graphical mode's, ADR-0092).
const browseMark = " /* BastionOS: export */"

// writeSQL writes the structure and the rows of the tables of m.
func writeSQL(ctx context.Context, db session, d dialect, mk *masker, m message, w io.Writer) error {
	head := fmt.Sprintf("-- BastionOS export of %s, %s\n-- Tables: their columns, primary keys, unique and check constraints, and rows.\n-- Not included: indexes, foreign keys, views, triggers, grants.\n\n",
		strings.ReplaceAll(exportPath(m), "\n", " "), time.Now().UTC().Format(time.RFC3339))
	if _, err := io.WriteString(w, head+d.begin()); err != nil {
		return err
	}
	schemas := map[string]bool{}
	for _, o := range m.Objects {
		t, err := d.table(ctx, db, o)
		if err != nil {
			return fmt.Errorf("%s: %w", qualifiedName(o), err)
		}
		if !schemas[o.Schema] {
			schemas[o.Schema] = true
			if c := d.schema(o.Schema); c != "" {
				if _, err := io.WriteString(w, "\n"+c+"\n"); err != nil {
					return err
				}
			}
		}
		if _, err := io.WriteString(w, "\n"+t.create+"\n"); err != nil {
			return err
		}
		if err := writeRows(ctx, db, d, o, t, mk.plan("", t.columns), w); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, d.end())
	return err
}

// writeRows writes INSERTs of the rows of o, sqlBatch rows each, masked by
// plan (ADR-0108): a masked value is written as a text literal.
func writeRows(ctx context.Context, db session, d dialect, o exportObject, t table, plan []*datamask.Rule, w io.Writer) error {
	if len(t.columns) == 0 {
		return nil
	}
	quoted := make([]string, len(t.columns))
	for i, c := range t.columns {
		quoted[i] = d.ident(c)
	}
	list := strings.Join(quoted, ", ")
	insert := "INSERT INTO " + d.qualified(o) + " (" + list + ")" + t.insertExtra + " VALUES\n" // #nosec G202 -- text of the export file, names quoted by d.ident, never run
	var b strings.Builder
	rows := 0
	flush := func() error {
		if rows == 0 {
			return nil
		}
		b.WriteString(";\n")
		_, err := io.WriteString(w, b.String())
		b.Reset()
		rows = 0
		return err
	}
	if t.beforeRows != "" {
		if _, err := io.WriteString(w, t.beforeRows+"\n"); err != nil {
			return err
		}
	}
	err := db.stream(ctx, "SELECT "+list+" FROM "+d.qualified(o)+browseMark, func([]column) error { return nil }, func(vals []any) error { // #nosec G202 -- names quoted by d.ident; the session's command policies decide the statement
		if rows == 0 {
			b.WriteString(insert)
		} else {
			b.WriteString(",\n")
		}
		b.WriteString("  (")
		maskValues(plan, vals)
		for i, v := range vals {
			if i > 0 {
				b.WriteString(", ")
			}
			switch x := v.(type) {
			case nil:
				b.WriteString("NULL")
			case []byte:
				b.WriteString(d.binary(x))
			case string:
				b.WriteString(d.literal(x))
			}
		}
		b.WriteString(")")
		rows++
		if rows >= sqlBatch {
			return flush()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := flush(); err != nil {
		return err
	}
	if t.afterRows != "" {
		if _, err := io.WriteString(w, t.afterRows+"\n"); err != nil {
			return err
		}
	}
	return nil
}

// literalDialects are how the engines read the literals of a query, for
// its credentials to be redacted from the record of its export.
var literalDialects = map[string]dbcore.Dialect{PostgreSQL: dbcore.PostgreSQL, MySQL: dbcore.MySQL,
	SQLServer: dbcore.SQLServer, Oracle: dbcore.Oracle}

// redactQuery is m with the credentials of its query replaced by "***",
// as the statement records have them (ADR-0068), so that the export's
// record does not keep them either.
func redactQuery(m message, protocol string) message {
	if m.SQL == "" {
		return m
	}
	d, ok := literalDialects[protocol]
	if !ok {
		d = dbcore.PostgreSQL
	}
	m.SQL, _ = dbcore.RedactStatement(m.SQL, d)
	return m
}
