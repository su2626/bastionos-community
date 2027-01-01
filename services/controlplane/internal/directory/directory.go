// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package directory synchronizes users and groups from LDAP and Active
// Directory into an organization (EP-IAM-04, EP-IAM-06, ADR-0029,
// docs/features/IAM-SSO-AD-SYNC.md).
//
// A directory is a connection (URL, TLS, bind account) and a scope (base
// DNs, filters, attribute names). A run reads the directory (ldap.go),
// compares it with what BastionOS holds (plan.go) and applies the
// difference in one transaction (sync.go):
//
//   - users are linked by the directory's immutable identifier (entryUUID,
//     objectGUID), never by name or e-mail; a new directory user whose
//     username is already taken is a conflict, not a link;
//   - directory groups are linked to BastionOS groups, created on first
//     sight when the directory says so, or mapped by an administrator;
//   - memberships from the directory are rows of source "directory": a run
//     never touches a membership an administrator granted;
//   - a user gone or disabled in the directory is disabled, which revokes
//     their sessions; one that comes back is enabled again only if the sync
//     had disabled it.
//
// The bind password is stored in OpenBao and read only to bind; the API
// never returns it.
package directory

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
	"github.com/su2626/bastionos/services/controlplane/internal/tasks"
)

// Flavors: the kind of directory server, which sets the default attribute
// names and how a disabled account is recognized.
const (
	FlavorActiveDirectory = "active_directory"
	FlavorOpenLDAP        = "openldap"
)

// Errors. Like iam's, they never wrap database or directory messages.
var (
	ErrNotFound = iam.ErrNotFound
	ErrConflict = iam.ErrConflict
	ErrInvalid  = iam.ErrInvalid
	// ErrVaultUnavailable wraps every failure of OpenBao.
	ErrVaultUnavailable = errors.New("secret store unavailable")
	// ErrNoBindSecret is returned when a directory has no bind password yet.
	ErrNoBindSecret = errors.New("directory has no bind password")
	// ErrDisabled is returned when a disabled directory is asked to run.
	ErrDisabled = errors.New("directory is disabled")
	// ErrBusy is returned when a run of the directory is already under way.
	ErrBusy = errors.New("a run of this directory is under way")
)

// Directory is the configuration and state of one directory.
type Directory struct {
	ID     uuid.UUID
	OrgID  uuid.UUID
	Name   string
	Flavor string
	URL    string
	// FallbackURLs are more servers of the same directory, tried in order
	// when URL cannot be reached (LDAP high availability).
	FallbackURLs         []string
	StartTLS             bool
	CAPEM                string
	BindDN               string
	HasBindSecret        bool
	UserBaseDN           string
	UserFilter           string
	GroupBaseDN          string
	GroupFilter          string
	IDAttribute          string
	UsernameAttribute    string
	DisplayNameAttribute string
	EmailAttribute       string
	GroupNameAttribute   string
	MemberAttribute      string
	CreateGroups         bool
	SyncIntervalMinutes  int
	Status               string
	LastRunAt            *time.Time
	LastSuccessAt        *time.Time
	LastError            string
	// Synchronized is set once a run was recorded or anything linked:
	// deleting then retires the directory (ADR-0115).
	Synchronized bool
	// ActiveUsers counts the active users it owns.
	ActiveUsers int
	CreatedAt   time.Time
	UpdatedAt   time.Time

	secretRef string
	hosts     Hosts
}

// Config is what an administrator sets. On create, empty filters and
// attribute names take the flavor's defaults; on update, nil keeps a field.
type Config struct {
	Name                 *string
	URL                  *string
	FallbackURLs         *[]string
	StartTLS             *bool
	CAPEM                *string
	BindDN               *string
	UserBaseDN           *string
	UserFilter           *string
	GroupBaseDN          *string
	GroupFilter          *string
	IDAttribute          *string
	UsernameAttribute    *string
	DisplayNameAttribute *string
	EmailAttribute       *string
	GroupNameAttribute   *string
	MemberAttribute      *string
	CreateGroups         *bool
	SyncIntervalMinutes  *int
	Status               *string
}

// defaults returns the filters and attribute names of a flavor.
func defaults(flavor string) map[string]string {
	if flavor == FlavorActiveDirectory {
		return map[string]string{
			"user_filter":            "(&(objectCategory=person)(objectClass=user))",
			"group_filter":           "(objectClass=group)",
			"id_attribute":           "objectGUID",
			"username_attribute":     "sAMAccountName",
			"display_name_attribute": "displayName",
			"email_attribute":        "mail",
			"group_name_attribute":   "cn",
			"member_attribute":       "member",
		}
	}
	return map[string]string{
		"user_filter":            "(objectClass=inetOrgPerson)",
		"group_filter":           "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))",
		"id_attribute":           "entryUUID",
		"username_attribute":     "uid",
		"display_name_attribute": "cn",
		"email_attribute":        "mail",
		"group_name_attribute":   "cn",
		"member_attribute":       "member",
	}
}

var (
	attributeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	// windowsNameRE is an account as Windows names it.
	windowsNameRE = regexp.MustCompile(`^([^@\\\s]+@[A-Za-z0-9.-]+|[^@\\/\s]+\\[^@\\/]+)$`)
	urlRE         = regexp.MustCompile(`^ldaps?://[^\s/?#[:cntrl:]]{1,500}$`)
)

func validText(s string, minLen, maxLen int) bool {
	n := utf8.RuneCountInString(s)
	return n >= minLen && n <= maxLen && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// checkURL accepts ldaps://host[:port] and ldap://host[:port]; ldap:// is
// accepted only with StartTLS (checked with the whole configuration).
func checkURL(raw string) bool {
	if !urlRE.MatchString(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	host, port := u.Hostname(), u.Port()
	if host == "" {
		return false
	}
	if port != "" {
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return false
		}
	}
	return net.ParseIP(host) != nil || validHostname(host)
}

func validHostname(h string) bool {
	if len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// maxFallbacks is the number of fallback servers a directory may have.
const maxFallbacks = 4

// checkFallbacks accepts up to maxFallbacks URLs, each a valid one in the
// same TLS mode as the primary, none repeated (the primary included).
func checkFallbacks(primary string, urls []string, startTLS bool) bool {
	if len(urls) > maxFallbacks {
		return false
	}
	seen := map[string]bool{strings.ToLower(primary): true}
	for _, u := range urls {
		if !checkURL(u) || strings.HasPrefix(u, "ldaps://") == startTLS || seen[strings.ToLower(u)] {
			return false
		}
		seen[strings.ToLower(u)] = true
	}
	return true
}

// servers returns the URLs of d in the order they are tried.
func (d Directory) servers() []string {
	return append([]string{d.URL}, d.FallbackURLs...)
}

// samePeers reports whether d binds as the same account and only to
// servers old already had, so that its password still fits.
func (d Directory) samePeers(old Directory) bool {
	known := old.servers()
	return d.StartTLS == old.StartTLS && d.BindDN == old.BindDN && !slices.ContainsFunc(d.servers(), func(u string) bool {
		return !slices.ContainsFunc(known, func(k string) bool { return strings.EqualFold(k, u) })
	})
}

// parseCA returns the certificates of a PEM bundle, or an error when it
// holds anything else.
func parseCA(s string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := []byte(s)
	n := 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, errors.New("not a certificate")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("no certificate")
	}
	return pool, nil
}

// validate checks a complete directory: every field in range, LDAP filters
// and DNs that parse, TLS required, a CA bundle that parses.
func (d *Directory) validate() error {
	d.Name = strings.TrimSpace(d.Name)
	d.URL = strings.TrimSpace(d.URL)
	if d.FallbackURLs == nil {
		d.FallbackURLs = []string{}
	}
	for i, u := range d.FallbackURLs {
		d.FallbackURLs[i] = strings.TrimSpace(u)
	}
	d.CAPEM = strings.TrimSpace(d.CAPEM)
	ok := validText(d.Name, 1, 128) &&
		(d.Flavor == FlavorActiveDirectory || d.Flavor == FlavorOpenLDAP) &&
		checkURL(d.URL) &&
		// No plaintext: ldaps://, or ldap:// with StartTLS.
		(strings.HasPrefix(d.URL, "ldaps://") != d.StartTLS) &&
		checkFallbacks(d.URL, d.FallbackURLs, d.StartTLS) &&
		len(d.CAPEM) <= 65536 &&
		(d.SyncIntervalMinutes == 0 || d.SyncIntervalMinutes >= 15 && d.SyncIntervalMinutes <= 1440) &&
		(d.Status == iam.StatusActive || d.Status == iam.StatusDisabled)
	if !ok {
		return ErrInvalid
	}
	for _, dn := range []*string{&d.BindDN, &d.UserBaseDN, &d.GroupBaseDN} {
		*dn = strings.TrimSpace(*dn)
		if !validText(*dn, 1, 1024) {
			return ErrInvalid
		}
		if _, err := ldap.ParseDN(*dn); err != nil {
			// Active Directory also binds user@domain and DOMAIN\user.
			if dn != &d.BindDN || d.Flavor != FlavorActiveDirectory || !windowsNameRE.MatchString(*dn) {
				return ErrInvalid
			}
		}
	}
	for _, f := range []*string{&d.UserFilter, &d.GroupFilter} {
		*f = strings.TrimSpace(*f)
		if !validText(*f, 1, 2048) {
			return ErrInvalid
		}
		if _, err := ldap.CompileFilter(*f); err != nil {
			return ErrInvalid
		}
	}
	for _, a := range []string{d.IDAttribute, d.UsernameAttribute, d.DisplayNameAttribute, d.EmailAttribute, d.GroupNameAttribute, d.MemberAttribute} {
		if !attributeRE.MatchString(a) {
			return ErrInvalid
		}
	}
	if d.CAPEM != "" {
		if _, err := parseCA(d.CAPEM); err != nil {
			return ErrInvalid
		}
	}
	return nil
}

// apply copies the fields set in c onto d.
func (c Config) apply(d *Directory) {
	set := func(dst *string, src *string) {
		if src != nil {
			*dst = *src
		}
	}
	set(&d.Name, c.Name)
	set(&d.URL, c.URL)
	set(&d.CAPEM, c.CAPEM)
	if c.FallbackURLs != nil {
		d.FallbackURLs = slices.Clone(*c.FallbackURLs)
	}
	set(&d.BindDN, c.BindDN)
	set(&d.UserBaseDN, c.UserBaseDN)
	set(&d.UserFilter, c.UserFilter)
	set(&d.GroupBaseDN, c.GroupBaseDN)
	set(&d.GroupFilter, c.GroupFilter)
	set(&d.IDAttribute, c.IDAttribute)
	set(&d.UsernameAttribute, c.UsernameAttribute)
	set(&d.DisplayNameAttribute, c.DisplayNameAttribute)
	set(&d.EmailAttribute, c.EmailAttribute)
	set(&d.GroupNameAttribute, c.GroupNameAttribute)
	set(&d.MemberAttribute, c.MemberAttribute)
	set(&d.Status, c.Status)
	if c.StartTLS != nil {
		d.StartTLS = *c.StartTLS
	}
	if c.CreateGroups != nil {
		d.CreateGroups = *c.CreateGroups
	}
	if c.SyncIntervalMinutes != nil {
		d.SyncIntervalMinutes = *c.SyncIntervalMinutes
	}
}

// fields lists, in a stable order, the fields c sets: for the audit trail.
func (c Config) fields() []string {
	out := []string{}
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"name", c.Name != nil}, {"url", c.URL != nil}, {"fallback_urls", c.FallbackURLs != nil}, {"start_tls", c.StartTLS != nil}, {"ca_pem", c.CAPEM != nil},
		{"bind_dn", c.BindDN != nil}, {"user_base_dn", c.UserBaseDN != nil}, {"user_filter", c.UserFilter != nil},
		{"group_base_dn", c.GroupBaseDN != nil}, {"group_filter", c.GroupFilter != nil}, {"id_attribute", c.IDAttribute != nil},
		{"username_attribute", c.UsernameAttribute != nil}, {"display_name_attribute", c.DisplayNameAttribute != nil},
		{"email_attribute", c.EmailAttribute != nil}, {"group_name_attribute", c.GroupNameAttribute != nil},
		{"member_attribute", c.MemberAttribute != nil}, {"create_groups", c.CreateGroups != nil},
		{"sync_interval_minutes", c.SyncIntervalMinutes != nil}, {"status", c.Status != nil},
	} {
		if f.set {
			out = append(out, f.name)
		}
	}
	return out
}

// Vault stores and reads bind passwords. Paths are relative to the KV v2
// mount.
type Vault interface {
	Write(ctx context.Context, path string, data map[string]any) (int, error)
	Read(ctx context.Context, path string, version int) (map[string]any, error)
	DestroyBefore(ctx context.Context, path string, keep int) error
	DestroyAll(ctx context.Context, path string) error
}

// SecretPath is where the bind password of a directory lives.
func SecretPath(org, id uuid.UUID) string {
	return "orgs/" + org.String() + "/directories/" + id.String()
}

// Store is the directory repository and sync engine.
type Store struct {
	// Tasks records the scheduler's passes (ADR-0128).
	Tasks *tasks.Recorder
	db    *store.DB
	iam   *iam.Store
	Vault Vault
	// Dial opens a connection to a directory; tests replace it.
	Dial func(ctx context.Context, d Directory, password string) (Source, error)
	// DialChecker opens a connection to check a login; tests replace it.
	DialChecker func(ctx context.Context, d Directory, password string) (Checker, error)
	turns       turns
	// Hosts gives the address of directory servers no DNS knows
	// (BASTION_DIRECTORY_HOSTS).
	Hosts Hosts
	// Log reports what fails in the background; may be nil.
	Log func(ctx context.Context, msg string, args ...any)
}

// New returns a store on db.
func New(db *store.DB) *Store {
	return &Store{db: db, iam: iam.New(db), Dial: DialLDAP, DialChecker: dialChecker}
}

func (s *Store) log(ctx context.Context, msg string, args ...any) {
	if s.Log != nil {
		s.Log(ctx, msg, args...)
	}
}

func newID() uuid.UUID { return uuid.Must(uuid.NewV7()) }

func now() time.Time { return time.Now().UTC() }

func (s *Store) inOrg(ctx context.Context, org uuid.UUID, fn func(pgx.Tx) error) error {
	if org == uuid.Nil {
		return ErrNotFound
	}
	return mapError(s.db.InOrg(ctx, org, fn))
}

func mapError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505": // unique_violation
			return ErrConflict
		case "23503": // foreign_key_violation
			return ErrNotFound
		case "23514", "22001", "22P02", "23502": // check, too long, invalid text, not null
			return ErrInvalid
		}
		return fmt.Errorf("database error %s", pg.Code)
	}
	return err
}

func changed(ctx context.Context, tx pgx.Tx, org uuid.UUID, resource, action string, id any, extra map[string]any) error {
	return audit.Append(ctx, tx, audit.Event{
		Schema: audit.AdminChange, Org: org, Outcome: audit.Success,
		Target: map[string]string{resource + "_id": fmt.Sprint(id)},
		Data:   audit.Change(resource, action, id, extra),
	})
}

const columns = `id, org_id, name, flavor, url, fallback_urls, start_tls, ca_pem, bind_dn, coalesce(bind_secret_ref, ''),
	user_base_dn, user_filter, group_base_dn, group_filter, id_attribute, username_attribute,
	display_name_attribute, email_attribute, group_name_attribute, member_attribute, create_groups,
	sync_interval_minutes, status, last_run_at, last_success_at, last_error, created_at, updated_at,
	(EXISTS (SELECT 1 FROM directory_syncs x WHERE x.org_id = directories.org_id AND x.directory_id = directories.id)
		OR EXISTS (SELECT 1 FROM directory_users x WHERE x.org_id = directories.org_id AND x.directory_id = directories.id)
		OR EXISTS (SELECT 1 FROM directory_groups x WHERE x.org_id = directories.org_id AND x.directory_id = directories.id)),
	(SELECT count(*) FROM directory_users x JOIN users u ON u.id = x.user_id
		WHERE x.org_id = directories.org_id AND x.directory_id = directories.id AND x.released_at IS NULL AND u.status = 'active')`

func scan(row pgx.CollectableRow) (Directory, error) {
	var d Directory
	err := row.Scan(&d.ID, &d.OrgID, &d.Name, &d.Flavor, &d.URL, &d.FallbackURLs, &d.StartTLS, &d.CAPEM, &d.BindDN, &d.secretRef,
		&d.UserBaseDN, &d.UserFilter, &d.GroupBaseDN, &d.GroupFilter, &d.IDAttribute, &d.UsernameAttribute,
		&d.DisplayNameAttribute, &d.EmailAttribute, &d.GroupNameAttribute, &d.MemberAttribute, &d.CreateGroups,
		&d.SyncIntervalMinutes, &d.Status, &d.LastRunAt, &d.LastSuccessAt, &d.LastError, &d.CreatedAt, &d.UpdatedAt,
		&d.Synchronized, &d.ActiveUsers)
	d.HasBindSecret = d.secretRef != ""
	return d, err
}

// Create adds a directory to org. Flavor is required; empty filters and
// attribute names take the flavor's defaults.
func (s *Store) Create(ctx context.Context, org uuid.UUID, flavor string, c Config) (Directory, error) {
	if flavor != FlavorActiveDirectory && flavor != FlavorOpenLDAP {
		return Directory{}, ErrInvalid
	}
	def := defaults(flavor)
	d := Directory{Flavor: flavor, Status: iam.StatusActive, CreateGroups: true, SyncIntervalMinutes: 60,
		UserFilter: def["user_filter"], GroupFilter: def["group_filter"], IDAttribute: def["id_attribute"],
		UsernameAttribute: def["username_attribute"], DisplayNameAttribute: def["display_name_attribute"],
		EmailAttribute: def["email_attribute"], GroupNameAttribute: def["group_name_attribute"],
		MemberAttribute: def["member_attribute"]}
	// An empty value means "the default" on create.
	for _, p := range []**string{&c.UserFilter, &c.GroupFilter, &c.IDAttribute, &c.UsernameAttribute,
		&c.DisplayNameAttribute, &c.EmailAttribute, &c.GroupNameAttribute, &c.MemberAttribute} {
		if *p != nil && strings.TrimSpace(**p) == "" {
			*p = nil
		}
	}
	c.Status = nil
	c.apply(&d)
	// The group base defaults to the user base.
	if c.GroupBaseDN == nil {
		d.GroupBaseDN = d.UserBaseDN
	}
	if err := d.validate(); err != nil {
		return Directory{}, err
	}
	var out Directory
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `INSERT INTO directories (id, org_id, name, flavor, url, start_tls, ca_pem, bind_dn,
				user_base_dn, user_filter, group_base_dn, group_filter, id_attribute, username_attribute,
				display_name_attribute, email_attribute, group_name_attribute, member_attribute, create_groups,
				sync_interval_minutes, fallback_urls)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
			RETURNING `+columns,
			newID(), org, d.Name, d.Flavor, d.URL, d.StartTLS, d.CAPEM, d.BindDN, d.UserBaseDN, d.UserFilter,
			d.GroupBaseDN, d.GroupFilter, d.IDAttribute, d.UsernameAttribute, d.DisplayNameAttribute,
			d.EmailAttribute, d.GroupNameAttribute, d.MemberAttribute, d.CreateGroups, d.SyncIntervalMinutes, d.FallbackURLs)
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, scan); err != nil {
			return err
		}
		return changed(ctx, tx, org, "directory", "create", out.ID, map[string]any{"name": out.Name, "flavor": out.Flavor})
	})
	return out, err
}

// Get returns one directory of org.
func (s *Store) Get(ctx context.Context, org, id uuid.UUID) (Directory, error) {
	var d Directory
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		var err error
		d, err = get(ctx, tx, org, id, false)
		return err
	})
	return d, err
}

func get(ctx context.Context, tx pgx.Tx, org, id uuid.UUID, lock bool) (Directory, error) {
	q := "SELECT " + columns + " FROM directories WHERE org_id = $1 AND id = $2 AND deleted_at IS NULL"
	if lock {
		q += " FOR UPDATE"
	}
	rows, err := tx.Query(ctx, q, org, id)
	if err != nil {
		return Directory{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scan)
}

// List returns the directories of org by name. An organization has a
// handful, so there is no paging.
func (s *Store) List(ctx context.Context, org uuid.UUID) ([]Directory, error) {
	var out []Directory
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT "+columns+" FROM directories WHERE org_id = $1 AND deleted_at IS NULL ORDER BY lower(name), id LIMIT 100", org)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, scan)
		return err
	})
	return out, err
}

// Update changes the fields set in c. The bind password serves only the
// servers and the account it was typed for: another one drops it, and
// nothing binds until SetBindSecret.
func (s *Store) Update(ctx context.Context, org, id uuid.UUID, c Config) (Directory, error) {
	fields := c.fields()
	if len(fields) == 0 {
		return Directory{}, ErrInvalid
	}
	var out Directory
	var dropped string
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		d, err := get(ctx, tx, org, id, true)
		if err != nil {
			return err
		}
		old := d
		c.apply(&d)
		if err := d.validate(); err != nil {
			return err
		}
		if !d.samePeers(old) {
			dropped = d.secretRef
		}
		rows, err := tx.Query(ctx, `UPDATE directories SET name = $3, url = $4, start_tls = $5, ca_pem = $6, bind_dn = $7,
				user_base_dn = $8, user_filter = $9, group_base_dn = $10, group_filter = $11, id_attribute = $12,
				username_attribute = $13, display_name_attribute = $14, email_attribute = $15,
				group_name_attribute = $16, member_attribute = $17, create_groups = $18,
				sync_interval_minutes = $19, status = $20, updated_at = $21, fallback_urls = $22,
				bind_secret_ref = CASE WHEN $23 THEN NULL ELSE bind_secret_ref END
			WHERE org_id = $1 AND id = $2 RETURNING `+columns,
			org, id, d.Name, d.URL, d.StartTLS, d.CAPEM, d.BindDN, d.UserBaseDN, d.UserFilter, d.GroupBaseDN,
			d.GroupFilter, d.IDAttribute, d.UsernameAttribute, d.DisplayNameAttribute, d.EmailAttribute,
			d.GroupNameAttribute, d.MemberAttribute, d.CreateGroups, d.SyncIntervalMinutes, d.Status, now(), d.FallbackURLs, dropped != "")
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, scan); err != nil {
			return err
		}
		extra := map[string]any{"fields": fields}
		if dropped != "" {
			extra["bind_secret_removed"] = true
		}
		if c.Status != nil {
			extra["status"] = *c.Status
		}
		return changed(ctx, tx, org, "directory", "update", id, extra)
	})
	if err == nil && dropped != "" {
		s.destroySecret(ctx, org, id, dropped)
	}
	return out, err
}

// destroySecret destroys the bind password ref names and the ones before
// it: a password set just after stays.
func (s *Store) destroySecret(ctx context.Context, org, id uuid.UUID, ref string) {
	path, ver, _ := strings.Cut(ref, "@")
	version, err := strconv.Atoi(ver)
	if err != nil || path != SecretPath(org, id) || s.Vault == nil {
		return
	}
	if err := s.Vault.DestroyBefore(ctx, path, version+1); err != nil {
		s.log(ctx, "removing a bind password failed", "directory", id.String(), "error", err)
	}
}

// ErrLastAdmin is returned when retiring a directory would disable the
// last active installation administrator.
var ErrLastAdmin = errors.New("the directory owns the last installation administrator")

// Deletion is what Delete did: the directory was removed, or retired with
// the users it disabled.
type Deletion struct {
	Retired       bool
	UsersDisabled int
}

// Delete removes a directory that never synchronized, with its bind
// password. One that did is retired (ADR-0115): it leaves every listing
// and frees its name, but its row and run history stay so the audit keeps
// resolving; the links of its users are released and the users it kept
// active are disabled (their sessions revoked); its groups stop feeding
// BastionOS groups, whose directory memberships go, the groups staying.
// A run under way makes it ErrBusy; disabling the last installation
// administrator, ErrLastAdmin.
func (s *Store) Delete(ctx context.Context, org, id uuid.UUID) (Deletion, error) {
	var ref string
	var out Deletion
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		d, err := get(ctx, tx, org, id, true)
		if err != nil {
			return err
		}
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtext('bastionos:directory:' || $1::text))", id).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return ErrBusy
		}
		ref = d.secretRef
		var used bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM directory_users WHERE org_id = $1 AND directory_id = $2)
				OR EXISTS (SELECT 1 FROM directory_groups WHERE org_id = $1 AND directory_id = $2)
				OR EXISTS (SELECT 1 FROM directory_syncs WHERE org_id = $1 AND directory_id = $2)`, org, id).Scan(&used); err != nil {
			return err
		}
		if !used {
			if _, err := tx.Exec(ctx, "DELETE FROM directories WHERE org_id = $1 AND id = $2", org, id); err != nil {
				return err
			}
			return changed(ctx, tx, org, "directory", "delete", id, map[string]any{"name": d.Name})
		}
		out.Retired = true
		n, err := retire(ctx, tx, org, id)
		if err != nil {
			return err
		}
		out.UsersDisabled = n
		return changed(ctx, tx, org, "directory", "delete", id, map[string]any{"name": d.Name, "retired": true, "users_disabled": n})
	})
	if err != nil {
		return Deletion{}, err
	}
	if ref != "" && s.Vault != nil {
		if err := s.Vault.DestroyAll(ctx, SecretPath(org, id)); err != nil {
			s.log(ctx, "removing a directory bind password failed", "directory", id.String(), "error", err)
		}
	}
	return out, nil
}

// retire carries out the retirement of a directory that synchronized, in
// tx, which holds the directory's row and run lock. It returns how many
// users it disabled.
func retire(ctx context.Context, tx pgx.Tx, org, id uuid.UUID) (int, error) {
	rows, err := tx.Query(ctx, `SELECT u.id FROM directory_users l JOIN users u ON u.id = l.user_id
		WHERE l.org_id = $1 AND l.directory_id = $2 AND l.released_at IS NULL AND u.status = 'active'
		ORDER BY u.id`, org, id)
	if err != nil {
		return 0, err
	}
	active, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, err
	}
	if len(active) > 0 {
		admins, err := lockSystemAdmins(ctx, tx, org)
		if err != nil {
			return 0, err
		}
		owned := 0
		for _, u := range active {
			if admins[u] {
				owned++
			}
		}
		if owned > 0 && owned >= len(admins) {
			return 0, ErrLastAdmin
		}
	}
	t := now()
	for _, u := range active {
		if err := setStatus(ctx, tx, u, iam.StatusDisabled, t); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE directory_users SET released_at = $3
		WHERE org_id = $1 AND directory_id = $2 AND released_at IS NULL`, org, id, t); err != nil {
		return 0, err
	}
	// As unmapping each group does: the memberships the directory brought
	// go, the groups stay.
	if _, err := tx.Exec(ctx, `DELETE FROM group_members m USING directory_groups g, directory_users l
		WHERE g.org_id = $1 AND g.directory_id = $2 AND g.group_id IS NOT NULL
			AND m.org_id = g.org_id AND m.group_id = g.group_id AND m.source = 'directory'
			AND l.org_id = m.org_id AND l.user_id = m.user_id AND l.directory_id = $2`, org, id); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE directory_groups SET released_group_id = group_id, group_id = NULL
		WHERE org_id = $1 AND directory_id = $2 AND group_id IS NOT NULL`, org, id); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE directories SET status = 'disabled', bind_secret_ref = NULL, deleted_at = $3, updated_at = $3
		WHERE org_id = $1 AND id = $2`, org, id, t); err != nil {
		return 0, err
	}
	return len(active), nil
}

// Limits of a bind password, matching the API contract.
const maxPassword = 1024

// SetBindSecret stores the password of the bind account. The directory row
// stays locked while OpenBao is written, so concurrent changes are recorded
// in order; superseded versions are destroyed afterwards. Such transactions
// are bounded (store.DB.VaultSlot) and the write has a short deadline, so
// a slow OpenBao cannot leave every pool connection waiting on it.
func (s *Store) SetBindSecret(ctx context.Context, org, id uuid.UUID, password string) error {
	if password == "" || len(password) > maxPassword || !utf8.ValidString(password) || strings.ContainsRune(password, 0) {
		return ErrInvalid
	}
	if s.Vault == nil {
		return ErrVaultUnavailable
	}
	path := SecretPath(org, id)
	var version int
	release, err := s.db.VaultSlot(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
	}
	err = func() error {
		defer release()
		return s.inOrg(ctx, org, func(tx pgx.Tx) error {
			if _, err := get(ctx, tx, org, id, true); err != nil {
				return err
			}
			vctx, cancel := context.WithTimeout(ctx, store.VaultTimeout)
			var err error
			version, err = s.Vault.Write(vctx, path, map[string]any{"password": password})
			cancel()
			if err != nil {
				return fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
			}
			if _, err := tx.Exec(ctx, "UPDATE directories SET bind_secret_ref = $3, updated_at = $4 WHERE org_id = $1 AND id = $2",
				org, id, path+"@"+strconv.Itoa(version), now()); err != nil {
				return err
			}
			return changed(ctx, tx, org, "directory", "bind_secret.set", id, map[string]any{"version": version})
		})
	}()
	if err != nil {
		return err
	}
	if err := s.Vault.DestroyBefore(ctx, path, version); err != nil {
		s.log(ctx, "destroying superseded bind passwords failed", "directory", id.String(), "error", err)
	}
	return nil
}

// bindPassword reads the recorded version of the bind password.
func (s *Store) bindPassword(ctx context.Context, d Directory) (string, error) {
	if d.secretRef == "" {
		return "", ErrNoBindSecret
	}
	if s.Vault == nil {
		return "", ErrVaultUnavailable
	}
	path, ver, ok := strings.Cut(d.secretRef, "@")
	version, err := strconv.Atoi(ver)
	if !ok || err != nil || version < 1 || path != SecretPath(d.OrgID, d.ID) {
		return "", fmt.Errorf("unexpected bind_secret_ref %q", d.secretRef)
	}
	data, err := s.Vault.Read(ctx, path, version)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrVaultUnavailable, err)
	}
	pw, _ := data["password"].(string)
	if pw == "" {
		return "", ErrNoBindSecret
	}
	return pw, nil
}
