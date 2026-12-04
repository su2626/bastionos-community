// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package workbench is the SQL workbench of the web console (ADR-0073,
// docs/features/SQL-WORKBENCH.md).
//
// The browser opens a WebSocket on Path and sends, as its first message,
// {"type":"open","ticket":…,"user":…,"database":…}, with a ticket the
// control plane gave the console and the user name a database client
// would give (user#account@asset). The gateway opens, with an ordinary
// driver, a client connection into its own protocol server, over an
// in-memory pipe, giving the ticket as the password: the session is then
// a database session like any other. The control plane decides it for
// the console session that asked for the ticket; the gateway applies the
// command policies, reports each statement and each execution, ends the
// session on expiry or termination. The workbench adds nothing to what a
// client may do, and bypasses nothing.
//
// Messages, all text: {"type":"query","id":…,"sql":…},
// {"type":"export","id":…,"format":…,"objects":[…]} (ADR-0093) and
// {"type":"cancel","id":…} from the browser; {"type":"ready",…},
// {"type":"result","id":…,"results":[…],"elapsed_ms":…},
// {"type":"export_data","id":…,"data":…}, {"type":"exported","id":…,…},
// {"type":"error","id":…,"code":…,"message":…} and
// {"type":"closed","reason":…} from the gateway.
package workbench

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/su2626/bastionos/libs/go/platform/datamask"
	"github.com/su2626/bastionos/libs/go/platform/drain"
	"github.com/su2626/bastionos/libs/go/platform/relaylink"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// Path is where the gateway accepts the workbench.
const Path = "/sql/ws"

// Protocols the workbench opens.
const (
	PostgreSQL = "postgresql"
	MySQL      = "mysql"
	SQLServer  = "sqlserver"
	// Oracle is opened by the workbench itself, the gateway having no
	// Oracle protocol server (ADR-0088).
	Oracle = "oracle"
)

// Limits bound what one query returns to the browser, and what the
// gateway holds of it.
type Limits struct {
	// Rows is the most rows of a result shown; the others are counted.
	Rows int
	// Cell is the most bytes of a value shown.
	Cell int
	// Bytes is the most bytes of one answer, values and the room of each
	// result, row and value counted.
	Bytes int
	// Results is the most results of one answer; the others are counted.
	Results int
}

// DefaultLimits are the workbench's limits.
var DefaultLimits = Limits{Rows: 1000, Cell: 4096, Bytes: 4 << 20, Results: 100}

const (
	openTimeout   = 10 * time.Second
	connectTimout = 20 * time.Second
	readLimit     = 1 << 20 // a long script
	pingInterval  = 30 * time.Second
	writeTimeout  = 30 * time.Second
	maxUser       = 512
	maxDatabase   = 128
)

// Server serves the workbench.
type Server struct {
	// Pipes are the in-memory listeners of the protocol servers, by
	// protocol; a protocol without one is not offered.
	Pipes map[string]*Pipe
	// Oracle opens Oracle Database sessions; nil offers none.
	Oracle *OracleServer
	Log    *slog.Logger
	Gate   *drain.Gate
	Limits Limits
	// CP records exports; ExportMax bounds each (DefaultExportMax when 0;
	// negative, no export).
	CP        TransferReporter
	ExportMax int64
}

// message is a message of the workbench, either way.
type message struct {
	Type     string `json:"type"`
	ID       int64  `json:"id,omitempty"`
	Ticket   string `json:"ticket,omitempty"`
	User     string `json:"user,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Database string `json:"database,omitempty"`
	SQL      string `json:"sql,omitempty"`
	Code     string `json:"code,omitempty"`
	Message  string `json:"message,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Results and ElapsedMS come with a result.
	Results   []Result `json:"results,omitempty"`
	ElapsedMS int64    `json:"elapsed_ms,omitempty"`
	// Omitted counts the results left out once the answer's limits were
	// reached.
	Omitted int `json:"omitted,omitempty"`
	// An export (ADR-0093): asked with Format, Database (for the record
	// and the file's name) and Objects; sent in export_data messages of
	// Data (base64), ended by an exported message with Name, Bytes and
	// SHA256.
	Format  string         `json:"format,omitempty"`
	Objects []exportObject `json:"objects,omitempty"`
	Data    string         `json:"data,omitempty"`
	Name    string         `json:"name,omitempty"`
	Bytes   int64          `json:"bytes,omitempty"`
	SHA256  string         `json:"sha256,omitempty"`
}

// Result is one result of a query: the rows of a statement that returns
// rows, or what a statement did.
type Result struct {
	Columns []string    `json:"columns"`
	Rows    [][]*string `json:"rows"`
	// RowCount is how many rows the statement returned, shown or not.
	RowCount int64 `json:"row_count"`
	// Truncated says that rows were left out; Clipped that values were
	// cut.
	Truncated bool `json:"truncated,omitempty"`
	Clipped   bool `json:"clipped,omitempty"`
	// Tag is what the server said of a statement (PostgreSQL), for
	// example "UPDATE 3".
	Tag string `json:"tag,omitempty"`
	// Masked lists the columns whose values a masking policy masked
	// (ADR-0108).
	Masked []int `json:"masked,omitempty"`
	plan   []*datamask.Rule
}

// Handler serves the workbench until ctx ends. origins lists the accepted
// Origin hosts (patterns of path.Match) besides the request's own host.
func (s *Server) Handler(ctx context.Context, origins []string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+Path, func(w http.ResponseWriter, r *http.Request) {
		// The database gateway is reached from inside only: a request the
		// relay entry marked opens nothing (ADR-0043).
		if _, marked := r.Header[http.CanonicalHeaderKey(relaylink.EntryHeader)]; marked {
			s.Log.Info("sql workbench refused: came through an access relay")
			http.Error(w, "not available from outside", http.StatusForbidden)
			return
		}
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: origins})
		if err != nil {
			s.Log.Info("sql workbench refused", "error", err.Error())
			return // Accept answered
		}
		s.serve(ctx, ws)
	})
	return mux
}

// Serve serves the workbench on ln until ctx ends, then ends the open
// sessions and waits for them.
func (s *Server) Serve(ctx context.Context, ln net.Listener, origins []string) error {
	var open sync.WaitGroup
	h := s.Handler(ctx, origins)
	hs := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			open.Add(1)
			defer open.Done()
			if s.Gate != nil {
				if s.Gate.Draining() {
					http.Error(w, "the gateway is stopping", http.StatusServiceUnavailable)
					return
				}
				defer s.Gate.Track()()
			}
			h.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	var closing <-chan struct{}
	if s.Gate != nil {
		closing = s.Gate.Closing()
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-closing:
			// No new session; open ones go on until ctx ends.
			_ = hs.Shutdown(context.WithoutCancel(ctx))
			<-ctx.Done()
		}
		_ = hs.Close()
	}()
	err := hs.Serve(ln)
	open.Wait()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func send(ctx context.Context, ws *websocket.Conn, m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return ws.Write(wctx, websocket.MessageText, b)
}

// refuse tells the browser why the workbench did not open, and closes.
func refuse(ws *websocket.Conn, code, msg string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = send(ctx, ws, message{Type: "error", Code: code, Message: msg})
	_ = ws.Close(websocket.StatusPolicyViolation, code)
}

// serve runs one workbench session.
func (s *Server) serve(ctx context.Context, ws *websocket.Conn) {
	defer func() { _ = ws.CloseNow() }()
	ws.SetReadLimit(readLimit)
	octx, cancel := context.WithTimeout(ctx, openTimeout)
	typ, data, err := ws.Read(octx)
	cancel()
	var open message
	if err != nil || typ != websocket.MessageText || json.Unmarshal(data, &open) != nil || open.Type != "open" ||
		open.Ticket == "" || open.User == "" || len(open.User) > maxUser || len(open.Database) > maxDatabase ||
		!utf8.ValidString(open.User) || !utf8.ValidString(open.Database) || strings.ContainsRune(open.User+open.Database, 0) {
		refuse(ws, "BAD_REQUEST", "The workbench did not open.")
		return
	}
	pipe := s.Pipes[open.Protocol]
	if pipe == nil && (open.Protocol != Oracle || s.Oracle == nil) {
		refuse(ws, "NOT_SQL", "The gateway does not open this database in the workbench.")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, connectTimout)
	var db session
	if pipe != nil {
		db, err = connect(cctx, pipe, open)
	} else {
		db, err = s.Oracle.open(ctx, cctx, open)
	}
	cancel()
	if err != nil {
		s.Log.Info("sql workbench did not open", "protocol", open.Protocol, "error", err.Error())
		refuse(ws, "REFUSED", refusal(err))
		return
	}
	defer func() { _ = db.close() }()
	log := s.Log.With("protocol", open.Protocol)
	mk, err := newMasker(db.grant(), open.Protocol)
	if err == nil && db.grant() == nil {
		err = errors.New("no grant to read masking policies from")
	}
	if err != nil {
		// Fail closed: without its policies, nothing is shown.
		log.Warn("sql workbench refused: its masking policies cannot be read", "error", err.Error())
		refuse(ws, "REFUSED", "The workbench did not open.")
		return
	}
	if mk != nil {
		log = log.With("masking_policies", len(db.grant().MaskingPolicies))
	}
	log.Info("sql workbench open")
	if err := send(ctx, ws, message{Type: "ready", Protocol: open.Protocol}); err != nil {
		return
	}
	s.loop(ctx, ws, db, mk, log)
}

// maskRefusal records m's SQL, which masking policy r refused, among the
// connection's statements, and is what the browser is told. The SQL never
// reaches the server, recorded or not.
func (s *Server) maskRefusal(ctx context.Context, db session, mk *masker, r *datamask.Rule, m message, log *slog.Logger) message {
	log.Info("sql workbench statement refused by a masking policy", "masking_policy", r.ID, "export", m.Type == "export")
	refused := message{Type: "error", ID: m.ID, Code: "MASKED", Message: refusalMessage(r)}
	g := db.grant()
	if s.CP == nil || g == nil {
		return refused
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := s.CP.Commands(rctx, *g, []dbcore.CommandItem{mk.refusal(m.SQL, r)}); err != nil {
		log.Warn("refused statement not recorded", "masking_policy", r.ID, "error", err.Error())
	}
	return refused
}

// loop runs the queries of an open session, one at a time, until the
// browser leaves, the session ends at the gateway or ctx ends.
func (s *Server) loop(ctx context.Context, ws *websocket.Conn, db session, mk *masker, log *slog.Logger) {
	lim := s.Limits
	if lim.Rows <= 0 {
		lim = DefaultLimits
	}
	if lim.Results <= 0 {
		lim.Results = DefaultLimits.Results
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		t := time.NewTicker(pingInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
				err := ws.Ping(pctx)
				cancel()
				if err != nil {
					stop()
					return
				}
			}
		}
	}()
	var mu sync.Mutex
	var running int64
	var cancelRun context.CancelFunc
	var runs sync.WaitGroup
	defer runs.Wait()
	var once sync.Once
	ended := func(reason string) {
		once.Do(func() {
			_ = send(context.WithoutCancel(ctx), ws, message{Type: "closed", Reason: reason})
			_ = ws.Close(websocket.StatusNormalClosure, reason)
			stop()
		})
	}
	go func() {
		// The protocol server closed its end: the session ended there
		// (expiry, termination by an administrator, gateway shutdown).
		select {
		case <-db.closed():
			log.Info("sql workbench session ended at the gateway")
			ended("session_ended")
		case <-ctx.Done():
		}
	}()
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			stop()
			return
		}
		var m message
		if typ != websocket.MessageText || json.Unmarshal(data, &m) != nil {
			_ = send(ctx, ws, message{Type: "error", Code: "BAD_REQUEST", Message: "Unreadable message."})
			continue
		}
		switch m.Type {
		case "cancel":
			mu.Lock()
			if running == m.ID && cancelRun != nil {
				cancelRun()
			}
			mu.Unlock()
		case "export":
			if !validExport(m) {
				_ = send(ctx, ws, message{Type: "error", ID: m.ID, Code: "BAD_REQUEST", Message: "Nothing to export."})
				continue
			}
			if r := mk.refused(m.SQL); m.SQL != "" && r != nil {
				_ = send(ctx, ws, s.maskRefusal(ctx, db, mk, r, m, log))
				continue
			}
			mu.Lock()
			if cancelRun != nil {
				mu.Unlock()
				_ = send(ctx, ws, message{Type: "error", ID: m.ID, Code: "BUSY", Message: "A query is still running."})
				continue
			}
			qctx, cancel := context.WithCancel(ctx)
			running, cancelRun = m.ID, cancel
			mu.Unlock()
			runs.Add(1)
			go func(m message) {
				defer runs.Done()
				last := s.export(qctx, ws, db, mk, m, log)
				mu.Lock()
				cancelRun()
				cancelRun = nil
				mu.Unlock()
				if !db.usable() {
					log.Info("sql workbench session lost during an export")
					ended("connection_lost")
					return
				}
				// Sent once the next operation may start, as for a query.
				_ = send(ctx, ws, last)
			}(m)
		case "query":
			if strings.TrimSpace(m.SQL) == "" || !utf8.ValidString(m.SQL) || strings.ContainsRune(m.SQL, 0) {
				_ = send(ctx, ws, message{Type: "error", ID: m.ID, Code: "BAD_REQUEST", Message: "Nothing to run."})
				continue
			}
			if r := mk.refused(m.SQL); r != nil {
				_ = send(ctx, ws, s.maskRefusal(ctx, db, mk, r, m, log))
				continue
			}
			mu.Lock()
			if cancelRun != nil {
				mu.Unlock()
				_ = send(ctx, ws, message{Type: "error", ID: m.ID, Code: "BUSY", Message: "A query is still running."})
				continue
			}
			qctx, cancel := context.WithCancel(ctx)
			running, cancelRun = m.ID, cancel
			mu.Unlock()
			runs.Add(1)
			go func(id int64, sql string) {
				defer runs.Done()
				began := time.Now()
				results, omitted, err := db.run(qctx, sql, lim, mk)
				cancelled := qctx.Err() != nil && ctx.Err() == nil
				mu.Lock()
				cancelRun()
				cancelRun = nil
				mu.Unlock()
				elapsed := time.Since(began).Milliseconds()
				if err != nil {
					if !db.usable() {
						log.Info("sql workbench session lost", "error", err.Error())
						ended("connection_lost")
						return
					}
					code := "SQL_ERROR"
					if cancelled {
						code = "CANCELLED"
					}
					_ = send(ctx, ws, message{Type: "error", ID: id, Code: code, Message: maskedQueryError(err, mk), ElapsedMS: elapsed})
					return
				}
				_ = send(ctx, ws, message{Type: "result", ID: id, Results: results, ElapsedMS: elapsed, Omitted: omitted})
			}(m.ID, m.SQL)
		default:
			_ = send(ctx, ws, message{Type: "error", ID: m.ID, Code: "BAD_REQUEST", Message: "Unknown message."})
		}
	}
}

// Room counted for each result, row and value besides their bytes: an
// answer of empty values or NULLs is bounded too.
const (
	resultRoom = 64
	rowRoom    = 16
	valueRoom  = 8
)

// collector builds the results of one query within the limits. Once an
// answer is full, the rows and results that follow are counted only.
type collector struct {
	lim Limits
	// mask masks the results of query (ADR-0108); nil masks nothing.
	mask  *masker
	query string

	bytes   int
	results []Result
	omitted int
	// spare takes the rows of an omitted result.
	spare Result
}

// begin starts a result with columns.
func (c *collector) begin(columns []string) *Result {
	room := resultRoom
	for _, col := range columns {
		room += len(col) + valueRoom
	}
	if len(c.results) >= c.lim.Results || c.bytes+room > c.lim.Bytes {
		c.omitted++
		c.spare = Result{Truncated: true}
		return &c.spare
	}
	c.bytes += room
	plan := c.mask.plan(c.query, columns)
	c.results = append(c.results, Result{Columns: columns, Rows: [][]*string{}, plan: plan, Masked: masked(plan)})
	return &c.results[len(c.results)-1]
}

// full reports whether r takes no more rows, which are then only
// counted.
func (c *collector) full(r *Result) bool {
	return r.Truncated || len(r.Rows) >= c.lim.Rows || c.bytes >= c.lim.Bytes
}

// skip counts a row of r that is not shown.
func (c *collector) skip(r *Result) {
	r.RowCount++
	r.Truncated = true
}

// add adds a row to r, or counts it once the limits are reached.
func (c *collector) add(r *Result, values []*string) {
	if c.full(r) {
		c.skip(r)
		return
	}
	r.RowCount++
	c.bytes += rowRoom
	for i, v := range values {
		c.bytes += valueRoom
		if v == nil {
			continue
		}
		if i < len(r.plan) && r.plan[i] != nil {
			*v = r.plan[i].Mask(*v)
		}
		if len(*v) > c.lim.Cell {
			*v = clip(*v, c.lim.Cell)
			r.Clipped = true
		}
		c.bytes += len(*v)
	}
	r.Rows = append(r.Rows, values)
}

// clip cuts s to at most n bytes, on a character boundary, and marks it.
func clip(s string, n int) string {
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// text is a value shown as text: valid UTF-8 as it is, other bytes in
// hexadecimal.
func text(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	const digits = "0123456789abcdef"
	out := make([]byte, 2, 2+2*len(b))
	out[0], out[1] = '\\', 'x'
	for _, x := range b {
		out = append(out, digits[x>>4], digits[x&15])
	}
	return string(out)
}
