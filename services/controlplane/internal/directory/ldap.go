// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/su2626/bastionos/libs/go/platform/targetguard"
)

// Entry is a user as the directory describes it.
type Entry struct {
	ExternalID  string
	DN          string // normalized (normDN)
	Username    string // as found; normalized by the plan
	DisplayName string
	Email       string
	Disabled    bool
	// Refusal is why Disabled is set (a Refused* reason).
	Refusal string
	// Principal is the userPrincipalName, Active Directory's name@domain.
	Principal string
	// Locked and PasswordExpired are Active Directory's, read at sign-in
	// only (adstate.go).
	Locked          bool
	PasswordExpired bool

	badPasswords  int64
	badPasswordAt time.Time
}

// GroupEntry is a group as the directory describes it. Members are
// normalized DNs of users and groups, or usernames in lower case when the
// member attribute is memberUid (posixGroup).
type GroupEntry struct {
	ExternalID string
	DN         string
	Name       string
	Members    []string
}

// Snapshot is what one run reads from the directory.
type Snapshot struct {
	Users  []Entry
	Groups []GroupEntry
	// MemberByUID is true when group members are usernames, not DNs.
	MemberByUID bool
	// DNSDomain and NetBIOS name the Active Directory domain, in lower
	// case; empty when they could not be read.
	DNSDomain, NetBIOS string
}

// Source reads a directory over one bound connection.
type Source interface {
	Fetch(ctx context.Context) (Snapshot, error)
	Close() error
}

// Limits of a run: beyond them the configuration is most likely wrong
// (scope too wide), and the run fails rather than flood the database.
const (
	maxEntries   = 100000
	pageSize     = 500
	dialTimeout  = 10 * time.Second
	opTimeout    = 60 * time.Second
	maxRangeRuns = 1000
)

// FailureError is a directory failure that is safe to show: a stable code
// and a short message that quotes no server text beyond the LDAP result
// code name.
type FailureError struct {
	Code    string
	Message string
}

func (e *FailureError) Error() string { return e.Code + ": " + e.Message }

func fail(code, msg string) error { return &FailureError{Code: code, Message: msg} }

// describe turns a go-ldap error into a FailureError: connection, TLS,
// bind, or search failure, with the LDAP result code when there is one.
func describe(stage string, err error) error {
	var fe *FailureError
	if errors.As(err, &fe) {
		return err
	}
	var le *ldap.Error
	if errors.As(err, &le) {
		name := ldap.LDAPResultCodeMap[le.ResultCode]
		if name == "" {
			name = "code " + strconv.Itoa(int(le.ResultCode))
		}
		var cert x509.UnknownAuthorityError
		var host x509.HostnameError
		var inv x509.CertificateInvalidError
		switch {
		case errors.As(err, &cert), errors.As(err, &host), errors.As(err, &inv):
			return fail("TLS_FAILED", "the server certificate is not trusted (check the CA and the host name)")
		case le.ResultCode == ldap.LDAPResultInvalidCredentials && stage == "bind":
			return fail("BIND_FAILED", "the bind DN or password was refused")
		case le.ResultCode == ldap.ErrorNetwork:
			if strings.Contains(strings.ToLower(le.Error()), "tls") || strings.Contains(le.Error(), "x509") {
				return fail("TLS_FAILED", "the TLS handshake failed")
			}
			return fail("UNREACHABLE", "the directory server could not be reached")
		case stage == "bind":
			return fail("BIND_FAILED", "bind refused: "+name)
		}
		return fail("SEARCH_FAILED", stage+" failed: "+name)
	}
	var cert x509.UnknownAuthorityError
	var host x509.HostnameError
	var inv x509.CertificateInvalidError
	var rec tls.RecordHeaderError
	if errors.As(err, &cert) || errors.As(err, &host) || errors.As(err, &inv) || errors.As(err, &rec) {
		return fail("TLS_FAILED", "the server certificate is not trusted (check the CA and the host name)")
	}
	return fail("UNREACHABLE", "the directory server could not be reached")
}

type ldapSource struct {
	conn *ldap.Conn
	d    Directory
}

// tlsConfig trusts the directory's CA bundle when it has one, the system's
// otherwise, and checks the host name of the server's URL.
func tlsConfig(d Directory, server string) (*tls.Config, error) {
	u, err := url.Parse(server)
	if err != nil {
		return nil, ErrInvalid
	}
	cfg := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if d.CAPEM != "" {
		pool, err := parseCA(d.CAPEM)
		if err != nil {
			return nil, ErrInvalid
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

// failover reports whether a failure of one server lets the next one be
// tried: it could not be reached or its TLS handshake failed. A refused
// bind is the directory's answer, the same on every server: trying the
// others would only multiply failed binds against the account's lockout.
func failover(err error) bool {
	var fe *FailureError
	return errors.As(err, &fe) && (fe.Code == "UNREACHABLE" || fe.Code == "TLS_FAILED")
}

// DialLDAP connects to the directory over TLS (LDAPS or StartTLS; never in
// clear) and binds with its bind account. Its servers are tried in order:
// URL, then each fallback, while the one tried cannot be reached. Each
// server gets an equal share of what is left of the context's deadline, so
// a dead first server cannot use it all.
func DialLDAP(ctx context.Context, d Directory, password string) (Source, error) {
	if password == "" {
		// An empty password is an unauthenticated bind, which many servers
		// accept: refuse it.
		return nil, ErrNoBindSecret
	}
	servers := d.servers()
	var last error
	for i, server := range servers {
		attempt, cancel := ctx, context.CancelFunc(func() {})
		if dl, ok := ctx.Deadline(); ok && i < len(servers)-1 {
			share := time.Until(dl) / time.Duration(len(servers)-i)
			attempt, cancel = context.WithTimeout(ctx, max(share, time.Millisecond))
		}
		src, err := dialServer(attempt, d, server, password)
		// Read before cancel, which makes attempt.Err() non-nil: only a
		// share that ran out turns a failure into "unreachable". A refused
		// bind stays a refused bind and is not tried on the next server.
		expired := attempt.Err() != nil
		cancel()
		if err == nil {
			return src, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if expired {
			// Its share ran out: the server is as good as unreachable.
			err = fail("UNREACHABLE", "the directory server could not be reached")
		}
		last = err
		if !failover(err) {
			return nil, err
		}
	}
	return nil, last
}

// addresses refuses what no directory has: the link (cloud metadata
// services), the unspecified address and multicast, checked on the address
// a name resolved to. A directory may be private, or on the loopback.
var addresses = &targetguard.Guard{AllowLoopback: true}

// dialServer connects to one server of the directory and binds.
func dialServer(ctx context.Context, d Directory, server, password string) (Source, error) {
	cfg, err := tlsConfig(d, server)
	if err != nil {
		return nil, err
	}
	var refused atomic.Bool
	dialer := &net.Dialer{Timeout: dialTimeout, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err == nil {
			err = addresses.CheckIP(ap.Addr())
		}
		if err != nil {
			refused.Store(true)
		}
		return err
	}}
	if dl, ok := ctx.Deadline(); ok {
		dialer.Deadline = dl
	}
	// The address set for this name (Store.Hosts), while cfg still checks
	// the certificate against the name.
	server = d.dialURL(server)
	opts := []ldap.DialOpt{ldap.DialWithDialer(dialer)}
	if strings.HasPrefix(server, "ldaps://") {
		opts = append(opts, ldap.DialWithTLSConfig(cfg))
	}
	conn, err := ldap.DialURL(server, opts...)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if refused.Load() {
			return nil, fail("UNREACHABLE", "address refused: link-local, unspecified or multicast")
		}
		return nil, describe("connect", err)
	}
	// Until the bind is done, the context bounds StartTLS and the bind too:
	// a server that accepts the connection and then stalls cannot hold a
	// login past its deadline.
	timeout := opTimeout
	if dl, ok := ctx.Deadline(); ok {
		timeout = min(timeout, max(time.Until(dl), time.Millisecond))
	}
	conn.SetTimeout(timeout)
	src := &ldapSource{conn: conn, d: d}
	stop := src.watch(ctx)
	defer stop()
	if !strings.HasPrefix(server, "ldaps://") {
		if !d.StartTLS {
			_ = conn.Close()
			return nil, ErrInvalid
		}
		if err := conn.StartTLS(cfg); err != nil {
			_ = conn.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, describe("starttls", err)
		}
	}
	if err := conn.Bind(d.BindDN, password); err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, describe("bind", err)
	}
	// The watch must be over before the caller cancels ctx, or it could
	// close the connection returned. If it already fired, the connection
	// is closed: the deadline came during the bind.
	if !stop() {
		return nil, context.DeadlineExceeded
	}
	conn.SetTimeout(opTimeout)
	return src, nil
}

func (s *ldapSource) Close() error { return s.conn.Close() }

// watch closes the connection when ctx ends, which aborts the operation
// under way. The returned function stops watching: once it returns, the
// connection will not be closed by the watch, and it reports false when
// the watch had already fired (the connection is closed).
func (s *ldapSource) watch(ctx context.Context) func() bool {
	return context.AfterFunc(ctx, func() { _ = s.conn.Close() })
}

func (s *ldapSource) search(ctx context.Context, base, filter string, attrs []string) ([]*ldap.Entry, error) {
	req := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(opTimeout/time.Second), false, filter, attrs, nil)
	// Simple paged results (RFC 2696): Active Directory returns at most
	// 1000 entries per request otherwise.
	paging := ldap.NewControlPaging(pageSize)
	req.Controls = []ldap.Control{paging}
	var out []*ldap.Entry
	for {
		res, err := s.conn.Search(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, describe("search", err)
		}
		if len(out)+len(res.Entries) > maxEntries {
			return nil, fail("TOO_MANY_ENTRIES", fmt.Sprintf("the search returned more than %d entries: narrow the base DN or the filter", maxEntries))
		}
		out = append(out, res.Entries...)
		p, ok := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok || len(p.Cookie) == 0 {
			return out, nil
		}
		paging.SetCookie(p.Cookie)
	}
}

// Fetch reads the users and groups in scope.
func (s *ldapSource) Fetch(ctx context.Context) (Snapshot, error) {
	defer s.watch(ctx)()
	d := s.d
	userAttrs := []string{d.IDAttribute, d.UsernameAttribute, d.DisplayNameAttribute, d.EmailAttribute}
	if d.Flavor == FlavorActiveDirectory {
		userAttrs = append(append(userAttrs, "userPrincipalName"), adStateAttributes...)
	} else {
		userAttrs = append(userAttrs, "nsAccountLock")
	}
	entries, err := s.search(ctx, d.UserBaseDN, d.UserFilter, userAttrs)
	if err != nil {
		return Snapshot{}, err
	}
	snap := Snapshot{MemberByUID: strings.EqualFold(d.MemberAttribute, "memberUid")}
	if d.Flavor == FlavorActiveDirectory {
		snap.DNSDomain, snap.NetBIOS = s.domain(ctx)
	}
	for _, e := range entries {
		snap.Users = append(snap.Users, userEntry(d, e))
	}
	entries, err = s.search(ctx, d.GroupBaseDN, d.GroupFilter, []string{d.IDAttribute, d.GroupNameAttribute, d.MemberAttribute})
	if err != nil {
		return Snapshot{}, err
	}
	for _, e := range entries {
		g := GroupEntry{ExternalID: externalID(d, e), DN: normDN(e.DN), Name: e.GetAttributeValue(d.GroupNameAttribute)}
		members, err := s.members(ctx, e, d.MemberAttribute)
		if err != nil {
			return Snapshot{}, err
		}
		for _, m := range members {
			if snap.MemberByUID {
				g.Members = append(g.Members, strings.ToLower(strings.TrimSpace(m)))
			} else {
				g.Members = append(g.Members, normDN(m))
			}
		}
		snap.Groups = append(snap.Groups, g)
	}
	return snap, nil
}

// members returns every value of the member attribute of e. Active
// Directory returns at most 1500 values of a large group at a time, as
// "member;range=0-1499": the rest is read by further requests on the group.
func (s *ldapSource) members(ctx context.Context, e *ldap.Entry, attr string) ([]string, error) {
	values := e.GetAttributeValues(attr)
	ranged, next, ok := rangeOf(e, attr)
	if !ok {
		return values, nil
	}
	values = append(values, ranged...)
	for i := 0; next >= 0; i++ {
		if i >= maxRangeRuns || len(values) > maxEntries {
			return nil, fail("TOO_MANY_ENTRIES", "a group has too many members")
		}
		req := ldap.NewSearchRequest(e.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, int(opTimeout/time.Second), false,
			"(objectClass=*)", []string{fmt.Sprintf("%s;range=%d-*", attr, next)}, nil)
		res, err := s.conn.Search(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, describe("search", err)
		}
		if len(res.Entries) != 1 {
			return nil, fail("SEARCH_FAILED", "a group changed while it was read")
		}
		var more []string
		more, next, ok = rangeOf(res.Entries[0], attr)
		if !ok {
			return nil, fail("SEARCH_FAILED", "a ranged member list ended without its last range")
		}
		values = append(values, more...)
	}
	return values, nil
}

// rangeOf finds the ranged values of attr in e ("member;range=0-1499") and
// returns them with the start of the next range, -1 after the last one.
func rangeOf(e *ldap.Entry, attr string) ([]string, int, bool) {
	prefix := strings.ToLower(attr) + ";range="
	for _, a := range e.Attributes {
		name := strings.ToLower(a.Name)
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		lo, hi, ok := strings.Cut(name[len(prefix):], "-")
		if !ok {
			return nil, 0, false
		}
		if hi == "*" {
			return a.Values, -1, true
		}
		end, err := strconv.Atoi(hi)
		if _, err2 := strconv.Atoi(lo); err != nil || err2 != nil || end < 0 {
			return nil, 0, false
		}
		return a.Values, end + 1, true
	}
	return nil, 0, false
}

func userEntry(d Directory, e *ldap.Entry) Entry {
	u := Entry{
		ExternalID:  externalID(d, e),
		DN:          normDN(e.DN),
		Username:    e.GetAttributeValue(d.UsernameAttribute),
		DisplayName: e.GetAttributeValue(d.DisplayNameAttribute),
		Email:       e.GetAttributeValue(d.EmailAttribute),
	}
	if d.Flavor == FlavorActiveDirectory {
		adState(&u, e, now())
		u.Principal = e.GetEqualFoldAttributeValue("userPrincipalName")
	} else if strings.EqualFold(e.GetAttributeValue("nsAccountLock"), "true") {
		u.Disabled, u.Refusal = true, RefusedAccount
	}
	return u
}

// externalID is the immutable identifier of an entry: objectGUID formatted
// as a GUID, a text attribute (entryUUID) as it is, other binary values in
// hexadecimal. An entry without one gets "", which the plan refuses.
func externalID(d Directory, e *ldap.Entry) string {
	raw := e.GetRawAttributeValue(d.IDAttribute)
	if len(raw) == 0 || len(raw) > 128 {
		return ""
	}
	if strings.EqualFold(d.IDAttribute, "objectGUID") && len(raw) == 16 {
		return formatGUID(raw)
	}
	if utf8.Valid(raw) && !strings.ContainsFunc(string(raw), func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return strings.ToLower(strings.TrimSpace(string(raw)))
	}
	return hex.EncodeToString(raw)
}

// formatGUID writes a Windows GUID: its first three fields are stored
// little-endian.
func formatGUID(b []byte) string {
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x",
		binary.LittleEndian.Uint32(b[0:4]), binary.LittleEndian.Uint16(b[4:6]), binary.LittleEndian.Uint16(b[6:8]), b[8:10], b[10:16])
}

// normDN gives one spelling of a DN: attribute types and values in lower
// case and escaped as RFC 4514 says, no spaces around separators. Directories compare DNs without case,
// and member values are not always spelled like the entry's own DN.
func normDN(s string) string {
	dn, err := ldap.ParseDN(s)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(s))
	}
	parts := make([]string, 0, len(dn.RDNs))
	for _, rdn := range dn.RDNs {
		atts := make([]string, 0, len(rdn.Attributes))
		for _, a := range rdn.Attributes {
			// Escaped again, so that a value holding a separator cannot
			// read as two RDNs: cn=a\,ou=b and cn=a,ou=b stay apart.
			atts = append(atts, strings.ToLower(a.Type)+"="+ldap.EscapeDN(strings.ToLower(a.Value)))
		}
		parts = append(parts, strings.Join(atts, "+"))
	}
	return strings.Join(parts, ",")
}
