// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// Assets in CSV (ADR-0131): the export writes the columns of
// AssetCSVHeader, and the import reads them back, so a file exported,
// edited in a spreadsheet and imported changes what was edited. An asset
// is matched by its name, which is unique in an organization regardless
// of case. Nodes are named by their path ("Production/Web"), zones by
// their name.

// AssetCSVHeader lists the columns of the assets CSV, in export order.
var AssetCSVHeader = []string{"name", "address", "platform", "protocols", "node", "zone", "tags", "description", "status"}

// MaxCSVRows is the most assets one import reads.
const MaxCSVRows = 2000

// Codes of a row of an import that cannot be imported.
const (
	CSVInvalidName        = "INVALID_NAME"
	CSVInvalidAddress     = "INVALID_ADDRESS"
	CSVUnknownPlatform    = "UNKNOWN_PLATFORM"
	CSVInvalidProtocols   = "INVALID_PROTOCOLS"
	CSVInvalidNode        = "INVALID_NODE"
	CSVUnknownZone        = "UNKNOWN_ZONE"
	CSVInvalidTags        = "INVALID_TAGS"
	CSVInvalidDescription = "INVALID_DESCRIPTION"
	CSVInvalidStatus      = "INVALID_STATUS"
	CSVInvalidRow         = "INVALID_ROW"
	CSVDuplicateName      = "DUPLICATE_NAME"
	CSVZoneNotAllowed     = "ZONE_NOT_ALLOWED"
	CSVStatusNotAllowed   = "STATUS_NOT_ALLOWED"
)

// Actions of a row of an import.
const (
	CSVCreate    = "create"
	CSVUpdate    = "update"
	CSVUnchanged = "unchanged"
	CSVSkip      = "skip" // the asset exists and updates were not asked for
	CSVFail      = "fail"
)

// ErrCSV is returned when a file cannot be read as an assets CSV at all;
// its message says why, without quoting the file.
type ErrCSV struct{ Reason string }

func (e *ErrCSV) Error() string { return e.Reason }

// AssetRow is one line of an assets CSV. An empty cell is unset: a new
// asset takes the default (the platform's protocols, no node, no zone, no
// tags, active), an existing one keeps its value.
type AssetRow struct {
	Line        int
	Name        string
	Address     string
	Platform    string
	Protocols   []Protocol // nil when unset
	Node        []string   // the path, nil when unset
	Zone        string
	Tags        []string // nil when unset
	Description *string
	Status      string
	// Code is set when the line is refused before the bastion is read.
	Code string
}

// uncell undoes what the export does to a value a spreadsheet would read
// as a formula (an apostrophe in front).
func uncell(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && v[0] == '\'' && strings.ContainsRune("=+-@\t\r", rune(v[1])) {
		return v[1:]
	}
	return v
}

// CSVCell is v as a spreadsheet reads it literally: a value that starts
// like a formula would be run by whoever opens the file.
func CSVCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// splitList splits a cell holding several values: spaces, commas,
// semicolons and vertical bars separate them.
func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' || r == ';' || r == '|' || r == '\t' })
}

// platformOf finds a platform by its ID or its display name, regardless of
// case.
func platformOf(v string) (Platform, bool) {
	for _, p := range platforms {
		if strings.EqualFold(p.ID, v) || strings.EqualFold(p.DisplayName, v) {
			return p, true
		}
	}
	return Platform{}, false
}

// parseProtocols reads "ssh:22 rdp" against platform p: a protocol without
// port takes the platform's default port.
func parseProtocols(v string, p Platform) ([]Protocol, bool) {
	var out []Protocol
	for _, f := range splitList(v) {
		name, port, hasPort := strings.Cut(strings.ToLower(f), ":")
		pr := Protocol{Name: name}
		for _, d := range p.Protocols {
			if d.Name == name {
				pr.Port = d.Port
			}
		}
		if hasPort {
			n, err := strconv.Atoi(port)
			if err != nil {
				return nil, false
			}
			pr.Port = n
		}
		out = append(out, pr)
	}
	if len(out) == 0 {
		return nil, false
	}
	_, ok := p.protocols(out)
	return out, ok
}

// parseNodePath splits "Production/Web" (a leading or trailing slash is
// ignored) and checks each name.
func parseNodePath(v string) ([]string, bool) {
	v = strings.Trim(v, "/")
	if v == "" {
		return nil, false
	}
	parts := strings.Split(v, "/")
	for i, s := range parts {
		parts[i] = strings.TrimSpace(s)
		if !validName(parts[i], 128, false) {
			return nil, false
		}
	}
	return parts, len(parts) <= 32
}

// ParseAssetCSV reads an assets CSV: UTF-8 (a byte order mark is
// skipped), a header line naming the columns in any order (name, address
// and platform are required), fields separated by commas or, as
// spreadsheets write in some languages, by semicolons. Each line is
// checked on its own; a line refused carries its Code.
func ParseAssetCSV(data []byte) ([]AssetRow, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) {
		return nil, &ErrCSV{"The file is not UTF-8 text."}
	}
	first, _, _ := bytes.Cut(data, []byte("\n"))
	r := csv.NewReader(bytes.NewReader(data))
	if bytes.Count(first, []byte(";")) > bytes.Count(first, []byte(",")) {
		r.Comma = ';'
	}
	r.FieldsPerRecord = -1
	header, err := r.Read()
	if errors.Is(err, io.EOF) {
		return nil, &ErrCSV{"The file is empty."}
	} else if err != nil {
		return nil, &ErrCSV{"The header line cannot be read as CSV."}
	}
	col := map[string]int{}
	for i, h := range header {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" && i == len(header)-1 {
			continue // a trailing separator
		}
		if !slices.Contains(AssetCSVHeader, h) {
			return nil, &ErrCSV{"Unknown column " + strconv.Quote(truncate(h, 40)) + ": the columns are " + strings.Join(AssetCSVHeader, ", ") + "."}
		}
		if _, dup := col[h]; dup {
			return nil, &ErrCSV{"The column " + h + " appears twice."}
		}
		col[h] = i
	}
	for _, h := range []string{"name", "address", "platform"} {
		if _, ok := col[h]; !ok {
			return nil, &ErrCSV{"The columns name, address and platform are required."}
		}
	}
	var rows []AssetRow
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		var pe *csv.ParseError
		if errors.As(err, &pe) {
			return nil, &ErrCSV{"Line " + strconv.Itoa(pe.StartLine) + " cannot be read as CSV (a quote is not closed or misplaced)."}
		} else if err != nil {
			return nil, &ErrCSV{"The file cannot be read as CSV."}
		}
		line, _ := r.FieldPos(0)
		cell := func(h string) string {
			i, ok := col[h]
			if !ok || i >= len(rec) {
				return ""
			}
			return uncell(rec[i])
		}
		if strings.Join(rec, "") == "" || strings.TrimSpace(strings.Join(rec, "")) == "" {
			continue // a blank line
		}
		if len(rows) == MaxCSVRows {
			return nil, &ErrCSV{"The file holds more than " + strconv.Itoa(MaxCSVRows) + " assets: split it."}
		}
		rows = append(rows, parseAssetRow(line, cell))
	}
	if len(rows) == 0 {
		return nil, &ErrCSV{"The file holds no asset."}
	}
	seen := map[string]int{}
	for i := range rows {
		k := strings.ToLower(rows[i].Name)
		if rows[i].Code == "" {
			if _, dup := seen[k]; dup {
				rows[i].Code = CSVDuplicateName
			}
		}
		seen[k] = i
	}
	return rows, nil
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func parseAssetRow(line int, cell func(string) string) AssetRow {
	row := AssetRow{Line: line, Name: cell("name"), Zone: cell("zone")}
	fail := func(code string) AssetRow { row.Code = code; return row }
	if !validName(row.Name, 200, true) {
		return fail(CSVInvalidName)
	}
	var ok bool
	if row.Address, ok = normalizeAddress(cell("address")); !ok {
		return fail(CSVInvalidAddress)
	}
	p, ok := platformOf(cell("platform"))
	if !ok {
		return fail(CSVUnknownPlatform)
	}
	row.Platform = p.ID
	if v := cell("protocols"); v != "" {
		if row.Protocols, ok = parseProtocols(v, p); !ok {
			return fail(CSVInvalidProtocols)
		}
	}
	if v := cell("node"); v != "" {
		if row.Node, ok = parseNodePath(v); !ok {
			return fail(CSVInvalidNode)
		}
	}
	if v := cell("tags"); v != "" {
		if row.Tags, ok = normalizeTags(splitList(v)); !ok {
			return fail(CSVInvalidTags)
		}
	}
	if v := cell("description"); v != "" {
		if !validDescription(v) {
			return fail(CSVInvalidDescription)
		}
		row.Description = &v
	}
	switch v := strings.ToLower(cell("status")); v {
	case "", iam.StatusActive, iam.StatusDisabled:
		row.Status = v
	default:
		return fail(CSVInvalidStatus)
	}
	return row
}

// PlannedAsset is what an import does, or would do, with one row.
type PlannedAsset struct {
	Row    AssetRow
	Action string
	Code   string    // why it fails, with CSVFail
	Asset  uuid.UUID // the existing asset, or the one created
	// Fields lists what an update changes.
	Fields []string
	// NewNodes are the nodes of the path to create.
	NewNodes int
	// zone is the zone the row names, uuid.Nil without one.
	zone    uuid.UUID
	current Asset
}

// AssetImportPlan is what an import of rows does: the action of each
// row, and the node paths it creates.
type AssetImportPlan struct {
	Rows     []PlannedAsset
	NewNodes [][]string
}

// csvTree is the node tree of an organization, to resolve paths.
type csvTree struct {
	byParent map[uuid.UUID]map[string]uuid.UUID // lower-cased name
}

func loadTree(ctx context.Context, tx pgx.Tx, org uuid.UUID) (csvTree, map[uuid.UUID]string, error) {
	rows, err := tx.Query(ctx, "SELECT id, coalesce(parent_id, '00000000-0000-0000-0000-000000000000'), name FROM nodes WHERE org_id = $1", org)
	if err != nil {
		return csvTree{}, nil, err
	}
	type n struct {
		id, parent uuid.UUID
		name       string
	}
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (n, error) {
		var x n
		return x, r.Scan(&x.id, &x.parent, &x.name)
	})
	if err != nil {
		return csvTree{}, nil, err
	}
	t := csvTree{byParent: map[uuid.UUID]map[string]uuid.UUID{}}
	parent := map[uuid.UUID]uuid.UUID{}
	name := map[uuid.UUID]string{}
	for _, x := range all {
		if t.byParent[x.parent] == nil {
			t.byParent[x.parent] = map[string]uuid.UUID{}
		}
		t.byParent[x.parent][strings.ToLower(x.name)] = x.id
		parent[x.id], name[x.id] = x.parent, x.name
	}
	paths := map[uuid.UUID]string{}
	var pathOf func(id uuid.UUID, depth int) string
	pathOf = func(id uuid.UUID, depth int) string {
		if p, ok := paths[id]; ok {
			return p
		}
		p := name[id]
		if up := parent[id]; up != uuid.Nil && depth < 64 {
			p = pathOf(up, depth+1) + "/" + p
		}
		paths[id] = p
		return p
	}
	for _, x := range all {
		pathOf(x.id, 0)
	}
	return t, paths, nil
}

// find returns the node at path and how many of its names are missing.
func (t csvTree) find(path []string) (uuid.UUID, int) {
	at := uuid.Nil
	for i, s := range path {
		id, ok := t.byParent[at][strings.ToLower(s)]
		if !ok {
			return uuid.Nil, len(path) - i
		}
		at = id
	}
	return at, 0
}

// PlanAssetImport works out, without changing anything, what importing
// rows does: a row whose name no asset carries creates one; otherwise,
// with update, the asset takes the row's values (an empty cell keeps
// what it has), or the row is skipped. status tells whether an existing
// asset may be disabled or re-enabled (assets:disable): a row that would
// is refused otherwise. closed, when set, is asked for
// each row to create or change, with the platform and protocols it sets
// ("" and nil for those an update keeps): it returns a code when the
// edition refuses one.
func (s *Store) PlanAssetImport(ctx context.Context, org uuid.UUID, rows []AssetRow, update, status bool,
	closed func(platform string, protocols []Protocol) (string, error)) (AssetImportPlan, error) {
	var plan AssetImportPlan
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		tree, _, err := loadTree(ctx, tx, org)
		if err != nil {
			return err
		}
		zones := map[string]uuid.UUID{}
		zrows, err := tx.Query(ctx, "SELECT lower(name), id FROM zones WHERE org_id = $1", org)
		if err != nil {
			return err
		}
		var zn string
		var zid uuid.UUID
		if _, err := pgx.ForEachRow(zrows, []any{&zn, &zid}, func() error { zones[zn] = zid; return nil }); err != nil {
			return err
		}
		names := make([]string, 0, len(rows))
		for _, r := range rows {
			names = append(names, strings.ToLower(r.Name))
		}
		arows, err := tx.Query(ctx, "SELECT "+assetColumns+" FROM assets a WHERE a.org_id = $1 AND lower(a.name) = ANY($2::text[])", org, names)
		if err != nil {
			return err
		}
		found, err := pgx.CollectRows(arows, scanAsset)
		if err != nil {
			return err
		}
		existing := map[string]Asset{}
		for _, a := range found {
			existing[strings.ToLower(a.Name)] = a
		}
		newPaths := map[string]bool{}
		for _, r := range rows {
			p := PlannedAsset{Row: r}
			if r.Code != "" {
				p.Action, p.Code = CSVFail, r.Code
				plan.Rows = append(plan.Rows, p)
				continue
			}
			var node uuid.UUID
			if r.Node != nil {
				node, p.NewNodes = tree.find(r.Node)
				if p.NewNodes > 0 {
					k := strings.ToLower(strings.Join(r.Node, "/"))
					if !newPaths[k] {
						newPaths[k] = true
						plan.NewNodes = append(plan.NewNodes, r.Node)
					}
				}
			}
			if r.Zone != "" {
				id, ok := zones[strings.ToLower(r.Zone)]
				if !ok {
					p.Action, p.Code = CSVFail, CSVUnknownZone
					plan.Rows = append(plan.Rows, p)
					continue
				}
				p.zone = id
			}
			cur, exists := existing[strings.ToLower(r.Name)]
			switch {
			case !exists:
				p.Action = CSVCreate
			case !update:
				p.Action, p.Asset = CSVSkip, cur.ID
			default:
				p.Asset, p.current = cur.ID, cur
				p.Fields = rowChanges(r, cur, node, p.NewNodes > 0, p.zone)
				p.Action = CSVUpdate
				if len(p.Fields) == 0 {
					p.Action = CSVUnchanged
				}
				if !status && slices.Contains(p.Fields, "status") {
					p.Action, p.Code = CSVFail, CSVStatusNotAllowed
				}
				// A zone is given only to an asset no zone's jump account
				// is on (checkZoned).
				if slices.Contains(p.Fields, "zone_id") && p.zone != uuid.Nil {
					if err := checkZoned(ctx, tx, org, cur.ID); errors.Is(err, ErrJumpInvalid) {
						p.Action, p.Code = CSVFail, CSVZoneNotAllowed
					} else if err != nil {
						return err
					}
				}
			}
			if closed != nil && (p.Action == CSVCreate || p.Action == CSVUpdate) {
				// An update is asked only about what it changes, as
				// UpdateAsset's callers are: a platform kept after the
				// edition stopped opening it still takes a description.
				platform, protocols := r.Platform, r.Protocols
				if p.Action == CSVUpdate {
					if !slices.Contains(p.Fields, "platform") {
						platform = ""
					}
					if !slices.Contains(p.Fields, "protocols") {
						protocols = nil
					}
				}
				code, err := closed(platform, protocols)
				if err != nil {
					return err
				}
				if code != "" {
					p.Action, p.Code = CSVFail, code
				}
			}
			if p.Action == CSVUpdate {
				// The protocols kept must suit a new platform.
				if pl, _ := PlatformByID(r.Platform); r.Protocols == nil && r.Platform != cur.Platform {
					if _, ok := pl.protocols(cur.Protocols); !ok {
						p.Action, p.Code = CSVFail, CSVInvalidProtocols
					}
				}
			}
			plan.Rows = append(plan.Rows, p)
		}
		return nil
	})
	return plan, err
}

// rowChanges lists the fields of cur that row changes.
func rowChanges(r AssetRow, cur Asset, node uuid.UUID, newNode bool, zone uuid.UUID) []string {
	var f []string
	if r.Name != cur.Name {
		f = append(f, "name") // the same name in another case
	}
	if r.Address != cur.Address {
		f = append(f, "address")
	}
	if r.Platform != cur.Platform {
		f = append(f, "platform")
	}
	if r.Protocols != nil && !sameProtocols(r.Protocols, cur.Protocols) {
		f = append(f, "protocols")
	}
	if r.Node != nil && (newNode || node != cur.NodeID) {
		f = append(f, "node_id")
	}
	if r.Zone != "" && zone != cur.ZoneID {
		f = append(f, "zone_id")
	}
	if r.Tags != nil && !slices.Equal(r.Tags, cur.Tags) {
		f = append(f, "tags")
	}
	if r.Description != nil && *r.Description != cur.Description {
		f = append(f, "description")
	}
	if r.Status != "" && r.Status != cur.Status {
		f = append(f, "status")
	}
	return f
}

func sameProtocols(a, b []Protocol) bool {
	key := func(ps []Protocol) []string {
		out := make([]string, 0, len(ps))
		for _, p := range ps {
			out = append(out, p.Name+":"+strconv.Itoa(p.Port))
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(key(a), key(b))
}

// ensureNodesTx returns, in tx, the node at path, creating the names
// missing, so that they are rolled back with the row that needs them.
func ensureNodesTx(ctx context.Context, tx pgx.Tx, org uuid.UUID, path []string) (uuid.UUID, error) {
	if err := lockTree(ctx, tx, org); err != nil {
		return uuid.Nil, err
	}
	at := uuid.Nil
	for _, name := range path {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `SELECT id FROM nodes WHERE org_id = $1
			AND coalesce(parent_id, '00000000-0000-0000-0000-000000000000') = $2 AND lower(name) = lower($3)`,
			org, at, name).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			n, err := CreateNodeTx(ctx, tx, org, at, name)
			if err != nil {
				return uuid.Nil, err
			}
			id = n.ID
		} else if err != nil {
			return uuid.Nil, err
		}
		at = id
	}
	return at, nil
}

// ApplyAssetImport carries out plan, one row at a time, each in its own
// transaction with the folders it creates: a row refused does not stop
// the others, but the edition's asset cap stops the creations
// (ErrAssetLimit is then the row's error, and the creations after it are
// not tried; updates are). It returns, for each row of the
// plan, the asset and the error, if any.
func (s *Store) ApplyAssetImport(ctx context.Context, org uuid.UUID, plan AssetImportPlan) ([]uuid.UUID, []error) {
	ids := make([]uuid.UUID, len(plan.Rows))
	errs := make([]error, len(plan.Rows))
	capped := false
	for i, p := range plan.Rows {
		ids[i] = p.Asset
		if p.Action != CSVCreate && p.Action != CSVUpdate {
			continue
		}
		// The cap refuses additions only: updates go on after it.
		if capped && p.Action == CSVCreate {
			errs[i] = ErrNotTried
			continue
		}
		r := p.Row
		more := map[string]any{"source": "csv"}
		if r.Status == iam.StatusDisabled && p.Action == CSVCreate {
			more["status"] = iam.StatusDisabled
		}
		errs[i] = s.inOrg(ctx, org, func(tx pgx.Tx) error {
			var node uuid.UUID
			if r.Node != nil && (p.Action == CSVCreate || slices.Contains(p.Fields, "node_id")) {
				var err error
				if node, err = ensureNodesTx(ctx, tx, org, r.Node); err != nil {
					return err
				}
			}
			if p.Action == CSVCreate {
				c := AssetCreate{Name: r.Name, Address: r.Address, Platform: r.Platform, NodeID: node, ZoneID: p.zone,
					Protocols: r.Protocols, Tags: r.Tags}
				if r.Description != nil {
					c.Description = *r.Description
				}
				if err := s.AdmitTx(ctx, tx); err != nil {
					return err
				}
				a, err := createAssetTx(ctx, tx, org, c, more)
				if err != nil {
					return err
				}
				ids[i] = a.ID
				if r.Status == iam.StatusDisabled {
					_, err = tx.Exec(ctx, "UPDATE assets SET status = $3 WHERE org_id = $1 AND id = $2", org, a.ID, iam.StatusDisabled)
				}
				return err
			}
			_, err := UpdateAssetTx(ctx, tx, org, p.Asset, assetUpdateOf(p, node))
			return err
		})
		if errors.Is(errs[i], ErrAssetLimit) {
			capped = true
		}
	}
	return ids, errs
}

// assetUpdateOf is the change a planned update makes.
func assetUpdateOf(p PlannedAsset, node uuid.UUID) AssetUpdate {
	r := p.Row
	up := AssetUpdate{}
	for _, f := range p.Fields {
		switch f {
		case "name":
			up.Name = &r.Name
		case "address":
			up.Address = &r.Address
		case "platform":
			up.Platform = &r.Platform
		case "protocols":
			up.Protocols = &r.Protocols
		case "node_id":
			up.Node = &node
		case "zone_id":
			zone := p.zone
			up.Zone = &zone
		case "tags":
			up.Tags = &r.Tags
		case "description":
			up.Description = r.Description
		case "status":
			up.Status = &r.Status
		}
	}
	return up
}

// ErrNotTried is the error of a row an import did not try, after the
// asset cap stopped it.
var ErrNotTried = errors.New("not tried")

// AssetImported records the summary of an import of assets in CSV
// (ADR-0131); each asset created or changed is recorded on its own too.
func (s *Store) AssetImported(ctx context.Context, org uuid.UUID, counts map[string]int, dryRun bool) error {
	if dryRun {
		return nil
	}
	extra := map[string]any{}
	for k, v := range counts {
		extra[k] = v
	}
	return s.inOrg(ctx, org, func(tx pgx.Tx) error {
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
			Target: map[string]string{"organization_id": org.String()}, Data: audit.Change("asset_import", "csv", org, extra)})
	})
}

// ExportAssets writes, through row, the assets of org that f keeps, as
// lines of the assets CSV (AssetCSVHeader), in creation order. The export
// is recorded first, with its filters; then the assets are read a page
// at a time. It returns how many were written.
func (s *Store) ExportAssets(ctx context.Context, org uuid.UUID, f AssetFilter, row func([]string) error) (int, error) {
	filters := map[string]any{}
	if f.Node != uuid.Nil {
		filters["node_id"] = f.Node.String()
	} else if f.Unfiled {
		filters["node_id"] = uuid.Nil.String()
	}
	if f.Zone != uuid.Nil {
		filters["zone_id"] = f.Zone.String()
	}
	for k, v := range map[string]string{"status": f.Status, "platform": f.Platform, "search": f.Search} {
		if v != "" {
			filters[k] = v
		}
	}
	if len(f.Tags) > 0 {
		filters["tags"] = f.Tags
	}
	var paths map[uuid.UUID]string
	zones := map[uuid.UUID]string{}
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		if _, paths, err = loadTree(ctx, tx, org); err != nil {
			return err
		}
		zrows, err := tx.Query(ctx, "SELECT id, name FROM zones WHERE org_id = $1", org)
		if err != nil {
			return err
		}
		var id uuid.UUID
		var name string
		if _, err := pgx.ForEachRow(zrows, []any{&id, &name}, func() error { zones[id] = name; return nil }); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
			Target: map[string]string{"organization_id": org.String()},
			Data:   audit.Change("assets", "export", org, map[string]any{"format": "csv", "filters": filters})})
	})
	if err != nil {
		return 0, err
	}
	n := 0
	page := iam.Page{Limit: maxLimit}
	for {
		items, next, err := s.ListAssets(ctx, org, f, page)
		if err != nil {
			return n, err
		}
		for _, a := range items {
			protocols := make([]string, 0, len(a.Protocols))
			for _, p := range a.Protocols {
				protocols = append(protocols, p.Name+":"+strconv.Itoa(p.Port))
			}
			cells := []string{a.Name, a.Address, a.Platform, strings.Join(protocols, " "), paths[a.NodeID], zones[a.ZoneID],
				strings.Join(a.Tags, " "), a.Description, a.Status}
			for i, v := range cells {
				cells[i] = CSVCell(v)
			}
			if err := row(cells); err != nil {
				return n, err
			}
			n++
		}
		if next == "" {
			return n, nil
		}
		after, err := iam.DecodeCursor(next)
		if err != nil {
			return n, err
		}
		page.After = after
	}
}
