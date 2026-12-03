// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package store

// Integration tests against a real PostgreSQL. They run when
// BASTION_TEST_DATABASE_URL points to a server where the user may create
// databases and roles (CI uses a postgres:17 service container), e.g.
//
//	BASTION_TEST_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/postgres?sslmode=disable'

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func testDB(t *testing.T) *DB {
	t.Helper()
	admin := os.Getenv("BASTION_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("BASTION_TEST_DATABASE_URL not set")
	}
	ctx := t.Context()
	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("connect admin: %v", err)
	}
	name := "bastionos_test_" + strings.ReplaceAll(uuid.NewString()[:13], "-", "")
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = conn.Exec(ctx, "DROP DATABASE "+name+" WITH (FORCE)")
		_ = conn.Close(ctx)
	})
	u, _ := url.Parse(admin)
	u.Path = "/" + name
	pw, _ := u.User.Password()
	user := u.User.Username()
	u.User = url.User(user)
	db, err := Open(ctx, &Config{URL: u.String(), Password: pw, MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

func migrated(t *testing.T) *DB {
	t.Helper()
	db := testDB(t)
	if _, err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func TestMigrateIsIdempotentAndSerialized(t *testing.T) {
	db := testDB(t)
	ctx := t.Context()
	if err := db.RequireCurrent(ctx); err == nil {
		t.Fatal("empty database reported current")
	}
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() { _, errs[i] = db.Migrate(ctx) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("concurrent migrate: %v", err)
		}
	}
	res, err := db.Migrate(ctx)
	if err != nil || len(res.Applied) != 0 || res.From != res.To {
		t.Fatalf("second migrate: %+v %v", res, err)
	}
	if err := db.RequireCurrent(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateDetectsTamperingAndNewerSchema(t *testing.T) {
	db := migrated(t)
	ctx := t.Context()
	if _, err := db.pool.Exec(ctx, "UPDATE schema_migrations SET checksum = 'x' WHERE version = 1"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("tampered migration: %v", err)
	}
	ms, _ := Migrations()
	if _, err := db.pool.Exec(ctx, "UPDATE schema_migrations SET checksum = $1 WHERE version = 1", ms[0].Checksum); err != nil {
		t.Fatal(err)
	}
	if _, err := db.pool.Exec(ctx, "INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, 'future', 'f')", len(ms)+1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx); !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("newer schema: %v", err)
	}
	// An older binary keeps serving during a rolling update.
	if err := db.RequireCurrent(ctx); err != nil {
		t.Fatalf("older binary must stay ready on a newer schema: %v", err)
	}
}

// createTenantTable creates a tenant-scoped table the way future migrations
// must: org_id column, then bastionos_enable_tenant_rls.
func createTenantTable(t *testing.T, db *DB) {
	t.Helper()
	_, err := db.pool.Exec(t.Context(), `
		CREATE TABLE test_items (
			id uuid PRIMARY KEY,
			org_id uuid NOT NULL REFERENCES organizations(id),
			label text NOT NULL);
		SELECT bastionos_enable_tenant_rls('test_items');
		GRANT SELECT, INSERT, UPDATE, DELETE ON test_items TO bastionos_app;`)
	if err != nil {
		t.Fatal(err)
	}
}

func createOrg(t *testing.T, db *DB, slug string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	err := db.InSystem(t.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), "INSERT INTO organizations (id, slug, display_name) VALUES ($1, $2, $2)", id, slug)
		return err
	})
	if err != nil {
		t.Fatalf("create org %s: %v", slug, err)
	}
	return id
}

func labels(t *testing.T, db *DB, org uuid.UUID) []string {
	t.Helper()
	var out []string
	run := func(tx pgx.Tx) error {
		rows, err := tx.Query(t.Context(), "SELECT label FROM test_items ORDER BY label")
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}
	var err error
	if org == uuid.Nil {
		err = db.InSystem(t.Context(), run)
	} else {
		err = db.InOrg(t.Context(), org, run)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func insertItem(db *DB, ctx context.Context, scope, owner uuid.UUID, label string) error {
	return db.InOrg(ctx, scope, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO test_items (id, org_id, label) VALUES ($1, $2, $3)", uuid.New(), owner, label)
		return err
	})
}

func isRLSViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "42501" // insufficient_privilege (RLS WITH CHECK)
}

func TestRowLevelSecurityIsolatesOrganizations(t *testing.T) {
	db := migrated(t)
	ctx := t.Context()
	createTenantTable(t, db)
	a, b := createOrg(t, db, "org-a"), createOrg(t, db, "org-b")

	for _, it := range []struct {
		org   uuid.UUID
		label string
	}{{a, "a1"}, {a, "a2"}, {b, "b1"}} {
		if err := insertItem(db, ctx, it.org, it.org, it.label); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(labels(t, db, a), ","); got != "a1,a2" {
		t.Errorf("org A sees %q", got)
	}
	if got := strings.Join(labels(t, db, b), ","); got != "b1" {
		t.Errorf("org B sees %q", got)
	}
	if got := labels(t, db, uuid.Nil); len(got) != 0 {
		t.Errorf("unscoped transaction sees tenant rows: %v", got)
	}

	// Writing a row for another organization is refused.
	if err := insertItem(db, ctx, a, b, "smuggled"); !isRLSViolation(err) {
		t.Errorf("cross-org insert: %v", err)
	}
	// Moving a row to another organization is refused.
	err := db.InOrg(ctx, a, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "UPDATE test_items SET org_id = $1", b)
		return err
	})
	if !isRLSViolation(err) {
		t.Errorf("cross-org update: %v", err)
	}
	// Updates and deletes never reach other organizations' rows.
	err = db.InOrg(ctx, a, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM test_items WHERE label = 'b1'")
		if err == nil && tag.RowsAffected() != 0 {
			return fmt.Errorf("deleted %d foreign rows", tag.RowsAffected())
		}
		return err
	})
	if err != nil {
		t.Error(err)
	}
	// Inside the sandbox the application role cannot switch RLS off or
	// alter the table. (RESET ROLE remains possible for the login user: RLS
	// is defence in depth behind the org-scoped repository layer; production
	// uses a login role that owns nothing, see DATABASE-SCHEMA.md.)
	for _, stmt := range []string{
		"SET LOCAL row_security = off",
		"ALTER TABLE test_items DISABLE ROW LEVEL SECURITY",
		"DROP POLICY tenant_isolation ON test_items",
	} {
		err := db.InOrg(ctx, a, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, "SELECT label FROM test_items")
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
			}
			return rows.Err()
		})
		if err == nil {
			t.Errorf("%q: not refused", stmt)
		}
	}
	if err := db.InOrg(ctx, uuid.Nil, func(pgx.Tx) error { return nil }); !errors.Is(err, ErrNoOrg) {
		t.Errorf("nil org: %v", err)
	}
}

func TestOrganizationsGuardrails(t *testing.T) {
	db := migrated(t)
	ctx := t.Context()
	var n int
	if err := db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT count(*) FROM organizations WHERE is_system AND id = $1", SystemOrgID).Scan(&n)
	}); err != nil || n != 1 {
		t.Fatalf("system organization: n=%d err=%v", n, err)
	}
	for name, stmt := range map[string]string{
		"create system org":  "INSERT INTO organizations (id, slug, display_name, is_system) VALUES (gen_random_uuid(), 'x', 'x', true)",
		"demote system org":  "UPDATE organizations SET is_system = false",
		"disable system org": "UPDATE organizations SET status = 'disabled' WHERE is_system",
		"delete org":         "DELETE FROM organizations",
		"bad slug":           "INSERT INTO organizations (id, slug, display_name) VALUES (gen_random_uuid(), 'Bad Slug', 'x')",
		"rename slug":        "UPDATE organizations SET slug = 'renamed'",
	} {
		err := db.InSystem(ctx, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, stmt); return err })
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestEveryTenantTableIsProtected is the schema lint for future migrations:
// any table with an org_id column must have RLS enabled and forced, and the
// tenant_isolation policy. Fails if a migration forgets
// bastionos_enable_tenant_rls.
func TestEveryTenantTableIsProtected(t *testing.T) {
	db := migrated(t)
	rows, err := db.pool.Query(t.Context(), `
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'tenant_isolation')
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'org_id' AND NOT a.attisdropped
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var rls, force, policy bool
		if err := rows.Scan(&name, &rls, &force, &policy); err != nil {
			t.Fatal(err)
		}
		if !rls || !force || !policy {
			t.Errorf("tenant table %s: rls=%v force=%v policy=%v", name, rls, force, policy)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// Any policy besides tenant_isolation may only widen reads, never
	// writes (e.g. member_lookup on org_members).
	var extra []string
	err = db.pool.QueryRow(t.Context(), `
		SELECT coalesce(array_agg(c.relname || '.' || p.polname), '{}') FROM pg_policy p
		JOIN pg_class c ON c.oid = p.polrelid
		WHERE p.polname <> 'tenant_isolation' AND p.polcmd <> 'r'`).Scan(&extra)
	if err != nil {
		t.Fatal(err)
	}
	if len(extra) > 0 {
		t.Errorf("policies other than tenant_isolation must be SELECT-only: %v", extra)
	}
}

// TestDedicatedRuntimeLogin checks the recommended production topology: the
// migrator owns the schema, the control plane logs in as a separate role
// that owns nothing and is only a member of bastionos_app. RESET ROLE then
// does not escape row-level security: the login role is neither owner nor
// superuser, so tenant policies still apply to it.
func TestDedicatedRuntimeLogin(t *testing.T) {
	owner := migrated(t)
	ctx := t.Context()
	createTenantTable(t, owner)
	a := createOrg(t, owner, "org-a")
	if err := insertItem(owner, ctx, a, a, "a1"); err != nil {
		t.Fatal(err)
	}

	role := "bastionos_rt_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	pw := uuid.NewString()
	if _, err := owner.pool.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'; GRANT bastionos_app TO %s", role, pw, role)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = owner.pool.Exec(context.Background(), "REVOKE bastionos_app FROM "+role)
		owner.Close()
		_, _ = owner.pool.Exec(context.Background(), "DROP ROLE "+role)
	})
	u, _ := url.Parse(owner.pool.Config().ConnString())
	u.User = url.User(role)
	u.Path = "/" + owner.pool.Config().ConnConfig.Database
	u.Host = fmt.Sprintf("%s:%d", owner.pool.Config().ConnConfig.Host, owner.pool.Config().ConnConfig.Port)
	rt, err := Open(ctx, &Config{URL: u.String(), Password: pw, MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	if got := strings.Join(labels(t, rt, a), ","); got != "a1" {
		t.Fatalf("runtime role sees %q", got)
	}
	if err := rt.RequireCurrent(ctx); err != nil {
		t.Fatalf("readiness check as the runtime login: %v", err)
	}
	err = rt.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "DELETE FROM schema_migrations")
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("runtime login can write the migration ledger: %v", err)
	}
	err = rt.InSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "RESET ROLE"); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM test_items").Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return fmt.Errorf("login role without org scope sees %d tenant rows", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = rt.InSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "RESET ROLE; SET LOCAL row_security = off")
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "SELECT count(*) FROM test_items")
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "row-level security") {
		t.Fatalf("login role switched row-level security off: %v", err)
	}
}

func TestPanicInTransactionReleasesConnection(t *testing.T) {
	db := migrated(t)
	ctx := t.Context()
	func() {
		defer func() { _ = recover() }()
		_ = db.InSystem(ctx, func(pgx.Tx) error { panic("boom") })
	}()
	if n := db.pool.Stat().AcquiredConns(); n != 0 {
		t.Fatalf("%d connections still held after a panicking transaction", n)
	}
}

// TestPolicyActionsMigrationAsSchemaOwner upgrades a database holding
// policies as a schema owner that is not a superuser, the production
// topology (DATABASE-SCHEMA.md §3), where row-level security applies to
// the owner too. Policies created before 0014 get the actions of their
// effect, and an insert without actions (a replica of the previous
// version during a rolling upgrade) still works.
func TestPolicyActionsMigrationAsSchemaOwner(t *testing.T) {
	admin := testDB(t)
	ctx := t.Context()
	role := "bastionos_own_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	pw := uuid.NewString()
	dbName := role + "_db"
	if _, err := admin.pool.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS", role, pw)); err != nil {
		t.Fatal(err)
	}
	// What the DBA does once (bastionos_app is shared by the cluster's test databases).
	if _, err := admin.pool.Exec(ctx, fmt.Sprintf(`DO $$ BEGIN
		IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bastionos_app') THEN
			CREATE ROLE bastionos_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
		END IF; END $$; GRANT bastionos_app TO %s`, role)); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.pool.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s OWNER %s", dbName, role)); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(admin.pool.Config().ConnString())
	u.User = url.User(role)
	u.Path = "/" + dbName
	u.Host = fmt.Sprintf("%s:%d", admin.pool.Config().ConnConfig.Host, admin.pool.Config().ConnConfig.Port)
	owner, err := Open(ctx, &Config{URL: u.String(), Password: pw, MaxConns: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		owner.Close()
		bg := context.Background()
		_, _ = admin.pool.Exec(bg, "DROP DATABASE "+dbName+" WITH (FORCE)")
		_, _ = admin.pool.Exec(bg, "REVOKE bastionos_app FROM "+role)
		_, _ = admin.pool.Exec(bg, "DROP ROLE "+role)
	})

	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	before := slices.IndexFunc(ms, func(m Migration) bool { return m.Version == 14 })
	if before < 0 {
		t.Fatal("migration 0014 not found")
	}
	if _, err := owner.migrate(ctx, coreLedger, ms[:before]); err != nil {
		t.Fatalf("migrate to 0013: %v", err)
	}
	org := createOrg(t, owner, "org-a")
	allow, deny := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	insert := func(id uuid.UUID, name, effect string) error {
		return owner.InOrg(ctx, org, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "INSERT INTO access_policies (id, org_id, name, effect) VALUES ($1, $2, $3, $4)", id, org, name, effect)
			return err
		})
	}
	if err := insert(allow, "allow", "allow"); err != nil {
		t.Fatal(err)
	}
	if err := insert(deny, "deny", "deny"); err != nil {
		t.Fatal(err)
	}

	if _, err := owner.migrate(ctx, coreLedger, ms); err != nil {
		t.Fatalf("migrate as the schema owner: %v", err)
	}
	actions := func(id uuid.UUID) string {
		t.Helper()
		var a []string
		err := owner.InOrg(ctx, org, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT actions FROM access_policies WHERE id = $1", id).Scan(&a)
		})
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(a, ",")
	}
	if got := actions(allow); got != "connect" {
		t.Fatalf("allow migrated with %q", got)
	}
	// 0073 gives a deny that took everything away export too.
	if got := actions(deny); got != "connect,download,export,upload" {
		t.Fatalf("deny migrated with %q", got)
	}

	// An insert that does not know actions, as the previous version's.
	legacyAllow, legacyDeny := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	if err := insert(legacyAllow, "legacy allow", "allow"); err != nil {
		t.Fatalf("legacy insert: %v", err)
	}
	if err := insert(legacyDeny, "legacy deny", "deny"); err != nil {
		t.Fatalf("legacy insert: %v", err)
	}
	if got := actions(legacyAllow) + " " + actions(legacyDeny); got != "connect connect,download,export,upload" {
		t.Fatalf("legacy inserts got %q", got)
	}

	// An update that changes the effect without actions, as the previous
	// version's: the actions follow the new effect.
	legacyUpdate := func(id uuid.UUID, effect string) {
		t.Helper()
		if err := owner.InOrg(ctx, org, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE access_policies SET effect = $2 WHERE id = $1", id, effect)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	legacyUpdate(legacyAllow, "deny")
	legacyUpdate(legacyDeny, "allow")
	if got := actions(legacyAllow) + " " + actions(legacyDeny); got != "connect,download,export,upload connect" {
		t.Fatalf("legacy effect changes got %q", got)
	}
	// This version writes the actions it means, even with a new effect.
	if err := owner.InOrg(ctx, org, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('bastionos.policy_actions', 'on', true)"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "UPDATE access_policies SET effect = 'deny', actions = '{upload}' WHERE id = $1", legacyDeny)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := actions(legacyDeny); got != "upload" {
		t.Fatalf("effect and actions changed together: %q", got)
	}

	// Row-level security is forced on the owner again.
	var forced bool
	if err := owner.pool.QueryRow(ctx, "SELECT relforcerowsecurity FROM pg_class WHERE oid = 'access_policies'::regclass").Scan(&forced); err != nil {
		t.Fatal(err)
	}
	if !forced {
		t.Fatal("row-level security no longer forced on access_policies")
	}
}

func TestExtensionMigrationsHaveTheirOwnLedger(t *testing.T) {
	db := testDB(t)
	ctx := t.Context()
	ext := fstest.MapFS{
		"0001_enterprise_one.sql": {Data: []byte("CREATE TABLE ext_one (id int)")},
		"0002_enterprise_two.sql": {Data: []byte("ALTER TABLE ext_one ADD COLUMN v text")},
	}
	if _, err := db.MigrateExtension(ctx, ext); err == nil {
		t.Fatal("extension migrated before the core")
	}
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.RequireExtensionCurrent(ctx, ext); err == nil {
		t.Fatal("missing extension migrations reported current")
	}
	res, err := db.MigrateExtension(ctx, ext)
	if err != nil || len(res.Applied) != 2 {
		t.Fatalf("extension migrate: %+v %v", res, err)
	}
	if err := db.RequireExtensionCurrent(ctx, ext); err != nil {
		t.Fatal(err)
	}
	// The core ledger is untouched: a Community binary stays current.
	if err := db.RequireCurrent(ctx); err != nil {
		t.Fatal(err)
	}
	// Back to Community: no extension, nothing required, nothing dropped.
	if err := db.RequireExtensionCurrent(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if res, err := db.MigrateExtension(ctx, nil); err != nil || len(res.Applied) != 0 {
		t.Fatalf("community migrate: %+v %v", res, err)
	}
	var n int
	if err := db.pool.QueryRow(ctx, "SELECT count(*) FROM enterprise_schema_migrations").Scan(&n); err != nil || n != 2 {
		t.Fatalf("ledger: %d %v", n, err)
	}
	// A Community binary never reads the Enterprise ledger, even one it
	// could not read.
	if _, err := db.pool.Exec(ctx, "REVOKE SELECT ON enterprise_schema_migrations FROM "+AppRole); err != nil {
		t.Fatal(err)
	}
	if err := db.RequireExtensionCurrent(ctx, nil); err != nil {
		t.Fatalf("community read the enterprise ledger: %v", err)
	}
	ext["0002_enterprise_two.sql"] = &fstest.MapFile{Data: []byte("SELECT 1")}
	if _, err := db.MigrateExtension(ctx, ext); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("tampered extension migration: %v", err)
	}
	// A failed first migration leaves the ledger readable by the runtime.
	fresh := testDB(t)
	if _, err := fresh.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	broken := fstest.MapFS{"0001_broken.sql": {Data: []byte("SELECT * FROM missing_table")}}
	if _, err := fresh.MigrateExtension(ctx, broken); err == nil {
		t.Fatal("broken migration applied")
	}
	if st, err := fresh.ExtensionStatus(ctx, broken); err != nil || st.Database != 0 {
		t.Fatalf("status after a failed migration: %+v %v", st, err)
	}
}

// An installation that worked in the system organization before 1.3.0
// opens on it again: migration 0085 disables the empty `main` that 0082
// made. One that holds nothing in the system organization keeps `main`.
func TestInstallationOrganizationInUse(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	upTo := func(db *DB, v int) {
		t.Helper()
		i := slices.IndexFunc(ms, func(m Migration) bool { return m.Version == v })
		if i < 0 {
			t.Fatalf("migration %04d not found", v)
		}
		if _, err := db.migrate(t.Context(), coreLedger, ms[:i]); err != nil {
			t.Fatalf("migrate before %04d: %v", v, err)
		}
	}
	mainStatus := func(db *DB) string {
		t.Helper()
		var s string
		if err := db.pool.QueryRow(t.Context(), "SELECT status FROM organizations WHERE slug = 'main'").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	ctx := t.Context()

	// Upgraded from 1.1 with its assets in the system organization.
	db := testDB(t)
	upTo(db, 82)
	if _, err := db.pool.Exec(ctx, "INSERT INTO assets (id, org_id, name, address, platform) VALUES ($1, $2, 'web-1', '10.0.0.1', 'linux')", uuid.New(), SystemOrgID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if s := mainStatus(db); s != "disabled" {
		t.Errorf("main left %s beside a system organization in use", s)
	}

	// A fresh installation: main is its organization.
	fresh := migrated(t)
	if s := mainStatus(fresh); s != "active" {
		t.Errorf("fresh installation: main is %s", s)
	}

	// Upgraded, then main put to use before 0085: kept.
	used := testDB(t)
	upTo(used, 85)
	if _, err := used.pool.Exec(ctx, "INSERT INTO assets (id, org_id, name, address, platform) VALUES ($1, $2, 'web-1', '10.0.0.1', 'linux')", uuid.New(), SystemOrgID); err != nil {
		t.Fatal(err)
	}
	if _, err := used.pool.Exec(ctx, "INSERT INTO assets (id, org_id, name, address, platform) SELECT $1, id, 'db-1', '10.0.0.2', 'linux' FROM organizations WHERE slug = 'main'", uuid.New()); err != nil {
		t.Fatal(err)
	}
	if _, err := used.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if s := mainStatus(used); s != "active" {
		t.Errorf("main in use was %s", s)
	}
}

// An installation made before the first administrator was given the
// installation's organization: migration 0087 makes the installation
// administrators members and org_admins of an unused `main`, and leaves
// alone a `main` that is in use or disabled.
func TestInstallationOrganizationAdmins(t *testing.T) {
	ms, err := Migrations()
	if err != nil {
		t.Fatal(err)
	}
	upTo := func(db *DB, v int) {
		t.Helper()
		i := slices.IndexFunc(ms, func(m Migration) bool { return m.Version == v })
		if i < 0 {
			t.Fatalf("migration %04d not found", v)
		}
		if _, err := db.migrate(t.Context(), coreLedger, ms[:i]); err != nil {
			t.Fatalf("migrate before %04d: %v", v, err)
		}
	}
	ctx := t.Context()
	// admin holds org_admin in the system organization, as the installer
	// leaves it; the returned function counts admin's bindings in main.
	setup := func(db *DB) (uuid.UUID, func() int) {
		t.Helper()
		admin := uuid.New()
		if _, err := db.pool.Exec(ctx, "INSERT INTO users (id, username, display_name) VALUES ($1, 'admin', 'admin')", admin); err != nil {
			t.Fatal(err)
		}
		if _, err := db.pool.Exec(ctx, "INSERT INTO org_members (org_id, user_id) VALUES ($1, $2)", SystemOrgID, admin); err != nil {
			t.Fatal(err)
		}
		if _, err := db.pool.Exec(ctx, "INSERT INTO role_bindings (id, org_id, role, user_id) VALUES (gen_random_uuid(), $1, 'org_admin', $2)", SystemOrgID, admin); err != nil {
			t.Fatal(err)
		}
		return admin, func() int {
			t.Helper()
			var n int
			if err := db.pool.QueryRow(ctx, `SELECT count(*) FROM role_bindings b JOIN org_members m USING (org_id, user_id)
				JOIN organizations o ON o.id = b.org_id WHERE o.slug = 'main' AND b.role = 'org_admin' AND b.user_id = $1`, admin).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
	}

	// A fresh installation of 1.3 or 1.4: main unused.
	db := testDB(t)
	upTo(db, 87)
	_, inMain := setup(db)
	if _, err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if n := inMain(); n != 1 {
		t.Errorf("installation administrator in main: %d bindings", n)
	}

	// main already has a member: left as it is.
	used := testDB(t)
	upTo(used, 87)
	_, inUsed := setup(used)
	other := uuid.New()
	if _, err := used.pool.Exec(ctx, "INSERT INTO users (id, username, display_name) VALUES ($1, 'alice', 'alice')", other); err != nil {
		t.Fatal(err)
	}
	if _, err := used.pool.Exec(ctx, "INSERT INTO org_members (org_id, user_id) SELECT id, $1 FROM organizations WHERE slug = 'main'", other); err != nil {
		t.Fatal(err)
	}
	if _, err := used.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if n := inUsed(); n != 0 {
		t.Errorf("main in use was given the administrator: %d bindings", n)
	}

	// main disabled by 0085: left as it is.
	off := testDB(t)
	upTo(off, 87)
	_, inOff := setup(off)
	if _, err := off.pool.Exec(ctx, "UPDATE organizations SET status = 'disabled' WHERE slug = 'main'"); err != nil {
		t.Fatal(err)
	}
	if _, err := off.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if n := inOff(); n != 0 {
		t.Errorf("disabled main was given the administrator: %d bindings", n)
	}
}
