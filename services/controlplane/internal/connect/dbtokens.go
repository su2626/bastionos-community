// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/audit"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/maskpolicy"
)

// Connection tokens for native database clients (ADR-0032). The console
// issues one to a signed-in user for an account; the client gives it as
// its password to the database gateway, which redeems it for each
// connection until it expires or is revoked.

// Audit schemas of database tokens.
const (
	DatabaseTokenIssued  = "bastionos.audit.database_token.issued/v1"  // #nosec G101 -- an audit schema, not a credential
	DatabaseTokenRevoked = "bastionos.audit.database_token.revoked/v1" // #nosec G101 -- an audit schema, not a credential
)

// Bounds and default of a token's validity.
const (
	DatabaseTokenMin     = time.Hour
	DatabaseTokenMax     = 24 * time.Hour
	DatabaseTokenDefault = 8 * time.Hour
)

// DatabaseTokenPrefix starts every token, so that one found in a client's
// configuration or a log is recognized.
const DatabaseTokenPrefix = "bdt_"

// Protocols of the database gateway: PostgreSQL (ADR-0032), MySQL and
// MariaDB (ADR-0033), Redis and Valkey (ADR-0060), MongoDB (ADR-0064),
// SQL Server (ADR-0065), and Kubernetes clusters (ADR-0072).
const (
	ProtocolPostgreSQL = "postgresql"
	ProtocolMySQL      = "mysql"
	ProtocolRedis      = "redis"
	ProtocolMongoDB    = "mongodb"
	ProtocolSQLServer  = "sqlserver"
	// ProtocolKubernetes is a cluster's API, reached with kubectl
	// (ADR-0072).
	ProtocolKubernetes = "kubernetes"
	// ProtocolOracle is Oracle Database: opened by the SQL workbench
	// (ADR-0088) and by thin clients, whose tokens route with their
	// service name (ADR-0110).
	ProtocolOracle = "oracle"
)

// databaseProtocols are the protocols a token may be issued for.
var databaseProtocols = []string{ProtocolKubernetes, ProtocolMySQL, ProtocolOracle, ProtocolPostgreSQL, ProtocolRedis, ProtocolMongoDB, ProtocolSQLServer}

// IsDatabaseProtocol says whether p is a protocol of the database gateway.
func IsDatabaseProtocol(p string) bool {
	return slices.Contains(databaseProtocols, p)
}

var (
	// ErrDatabaseTokenInvalid means the token is unknown, revoked, expired,
	// or does not match the user name the client gave.
	ErrDatabaseTokenInvalid = errors.New("invalid database token")
	// ErrNotDatabase means the asset offers no database protocol.
	ErrNotDatabase = errors.New("the asset offers no database protocol")
	// ErrTokenValidity means the validity asked for is out of bounds.
	ErrTokenValidity = errors.New("token validity out of bounds")
	// ErrOracleService means an Oracle token was asked without a valid
	// service name of the database (ADR-0110).
	ErrOracleService = errors.New("an Oracle token needs the service name of the database")
)

// DatabaseToken is a connection token. Token is set only when it is issued.
type DatabaseToken struct {
	ID         uuid.UUID
	Token      string
	Account    uuid.UUID
	AssetName  string
	Username   string
	Protocol   string
	Port       int
	CreatedAt  time.Time
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
	// OracleRoute is the service name an Oracle client connects to, and
	// OracleService the database's on the asset (ADR-0110).
	OracleRoute   string
	OracleService string
}

// ClientUser is the user name a database client gives: the BastionOS user,
// the account and the asset, as for the SSH gateway.
func ClientUser(user, account, asset string) string {
	return user + "#" + account + "@" + asset
}

// DatabaseClaim is what a redeemed token stands for.
type DatabaseClaim struct {
	Token   uuid.UUID
	Org     uuid.UUID
	User    iam.User
	Account uuid.UUID
	// Confirmed: a reviewer confirmed the token (ADR-0138).
	Confirmed bool
}

// IssueDatabaseToken gives user a token for account@asset of org, valid
// ttl (0 is DatabaseTokenDefault). The access decision is checked now so
// that the console can say at once that access is refused; it is made
// again, and audited, at each connection. service is the database's
// service name, which an Oracle token needs (ADR-0110).
func (s *Service) IssueDatabaseToken(ctx context.Context, user iam.User, session, org uuid.UUID, account, asset, service string, ttl time.Duration, client netip.Addr) (DatabaseToken, error) {
	if ttl == 0 {
		ttl = DatabaseTokenDefault
	}
	if ttl < DatabaseTokenMin || ttl > DatabaseTokenMax {
		return DatabaseToken{}, ErrTokenValidity
	}
	if err := s.member(ctx, user.ID, org); err != nil {
		return DatabaseToken{}, err
	}
	var t DatabaseToken
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT ac.id, a.name, ac.username FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND lower(a.name) = lower($2) AND ac.username = $3`, org, asset, account).
			Scan(&t.Account, &t.AssetName, &t.Username)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT protocol, port FROM asset_protocols p JOIN accounts ac ON ac.org_id = p.org_id AND ac.asset_id = p.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2 AND p.protocol = ANY($3) ORDER BY protocol LIMIT 1`, org, t.Account, databaseProtocols).
			Scan(&t.Protocol, &t.Port)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows) && t.Account == uuid.Nil:
		return DatabaseToken{}, ErrTargetNotFound
	case errors.Is(err, pgx.ErrNoRows):
		return DatabaseToken{}, ErrNotDatabase
	case err != nil:
		return DatabaseToken{}, err
	}
	now := s.now()
	d, err := s.access.Decide(ctx, org, access.Request{User: user.ID, Account: t.Account, Protocol: t.Protocol, SourceIP: client, At: now})
	if errors.Is(err, iam.ErrNotFound) {
		return DatabaseToken{}, ErrTargetNotFound
	} else if err != nil {
		return DatabaseToken{}, err
	}
	if !d.Allowed {
		return DatabaseToken{}, &DeniedError{Reason: d.Reason}
	}
	if !slices.Contains(d.Actions, access.ActionConnect) {
		return DatabaseToken{}, &DeniedError{Reason: "action_not_allowed"}
	}
	if err := s.assetFrozen(ctx, org, user.ID, t.Account); err != nil {
		return DatabaseToken{}, err
	}
	confirmed := d.Confirm != nil
	if confirmed && !preconfirmed(ctx) {
		if err := s.confirmed(ctx, user, session, org, t.Account, t.Protocol, client, d, canWait(ctx)); err != nil {
			return DatabaseToken{}, err
		}
	}
	// Results are masked in the SQL workbench only (ADR-0108): a token
	// would open a client that sees them unmasked.
	var masked bool
	if err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		ps, err := maskpolicy.ApplicableTx(ctx, tx, org, maskpolicy.Scope{User: user.ID, Account: t.Account, Protocol: t.Protocol})
		masked = len(ps) > 0
		return err
	}); err != nil {
		return DatabaseToken{}, err
	}
	if masked {
		return DatabaseToken{}, &DeniedError{Reason: ReasonMaskedWorkbenchOnly}
	}
	var ora *oracleToken
	if t.Protocol == ProtocolOracle {
		if !oracleServiceName.MatchString(service) {
			return DatabaseToken{}, ErrOracleService
		}
		if ora, err = newOracleToken(org); err != nil {
			return DatabaseToken{}, err
		}
		t.OracleRoute, t.OracleService = ora.route, service
	}
	secret := make([]byte, 32)
	if ora != nil {
		secret = ora.secret
	} else if _, err := rand.Read(secret); err != nil {
		return DatabaseToken{}, err
	}
	digest := sha256.Sum256(secret)
	t.ID = uuid.Must(uuid.NewV7())
	t.CreatedAt, t.ExpiresAt = now, now.Add(ttl)
	actor := audit.UserActor(user.ID, user.Username)
	err = s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		// Tokens of no use for a day are forgotten.
		if _, err := tx.Exec(ctx, "DELETE FROM database_tokens WHERE org_id = $1 AND (expires_at < $2 OR revoked_at < $2)", org, now.Add(-24*time.Hour)); err != nil {
			return err
		}
		if ora == nil {
			if _, err := tx.Exec(ctx, `INSERT INTO database_tokens (id, token_hash, org_id, user_id, account_id, created_at, expires_at, confirmed)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, t.ID, digest[:], org, user.ID, t.Account, now, t.ExpiresAt, confirmed); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `INSERT INTO database_tokens (id, token_hash, org_id, user_id, account_id, created_at, expires_at,
				oracle_route, oracle_service, oracle_verifier_salt, oracle_verifier_key, confirmed)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`, t.ID, digest[:], org, user.ID, t.Account, now, t.ExpiresAt,
			ora.route, service, ora.salt, ora.key, confirmed); err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{Schema: DatabaseTokenIssued, Org: org, Actor: &actor, SessionID: session.String(),
			Target:  map[string]string{"account_id": t.Account.String(), "token_id": t.ID.String()},
			Outcome: audit.Success,
			Data: map[string]any{"asset": t.AssetName, "account": t.Username, "protocol": t.Protocol,
				"expires_at": t.ExpiresAt.UTC().Format(time.RFC3339), "source_ip": addr(client)}})
	})
	if err != nil {
		return DatabaseToken{}, err
	}
	if ora != nil {
		t.Token = ora.token
	} else {
		t.Token = DatabaseTokenPrefix + base64.RawURLEncoding.EncodeToString(append(org[:], secret...))
	}
	return t, nil
}

// ListDatabaseTokens returns user's tokens in org that have not expired,
// newest first, revoked ones included until they would have expired.
func (s *Service) ListDatabaseTokens(ctx context.Context, user, org uuid.UUID) ([]DatabaseToken, error) {
	if err := s.member(ctx, user, org); err != nil {
		return nil, err
	}
	out := []DatabaseToken{}
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT t.id, t.account_id, a.name, ac.username,
				coalesce((SELECT p.protocol FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = ANY($4) ORDER BY p.protocol LIMIT 1), ''),
				coalesce((SELECT p.port FROM asset_protocols p WHERE p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = ANY($4) ORDER BY p.protocol LIMIT 1), 0),
				t.created_at, t.expires_at, t.revoked_at, t.last_used_at, coalesce(t.oracle_route, ''), coalesce(t.oracle_service, '')
			FROM database_tokens t JOIN accounts ac ON ac.org_id = t.org_id AND ac.id = t.account_id
			JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE t.org_id = $1 AND t.user_id = $2 AND t.expires_at > $3
			ORDER BY t.created_at DESC LIMIT 200`, org, user, s.now(), databaseProtocols)
		if err != nil {
			return err
		}
		for rows.Next() {
			var t DatabaseToken
			if err := rows.Scan(&t.ID, &t.Account, &t.AssetName, &t.Username, &t.Protocol, &t.Port, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt, &t.LastUsedAt, &t.OracleRoute, &t.OracleService); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeDatabaseToken revokes one of user's tokens in org. Connections
// already open stay open; an administrator ends them like any other.
func (s *Service) RevokeDatabaseToken(ctx context.Context, user iam.User, session, org, id uuid.UUID) error {
	if err := s.member(ctx, user.ID, org); err != nil {
		return err
	}
	actor := audit.UserActor(user.ID, user.Username)
	return s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		var account uuid.UUID
		err := tx.QueryRow(ctx, `UPDATE database_tokens SET revoked_at = $4
			WHERE org_id = $1 AND user_id = $2 AND id = $3 AND revoked_at IS NULL AND expires_at > $4 RETURNING account_id`,
			org, user.ID, id, s.now()).Scan(&account)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrTargetNotFound
		} else if err != nil {
			return err
		}
		return audit.Append(ctx, tx, audit.Event{Schema: DatabaseTokenRevoked, Org: org, Actor: &actor, SessionID: session.String(),
			Target: map[string]string{"account_id": account.String(), "token_id": id.String()}, Outcome: audit.Success,
			Data: map[string]any{}})
	})
}

// RedeemDatabaseToken checks token, given with the client's user name, and
// returns what it stands for. The user must be active and still a member:
// the connection is then decided as any other (Authorize).
func (s *Service) RedeemDatabaseToken(ctx context.Context, token, clientUser string) (DatabaseClaim, error) {
	rest, ok := strings.CutPrefix(token, DatabaseTokenPrefix)
	if !ok {
		return DatabaseClaim{}, ErrDatabaseTokenInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(raw) != 16+32 {
		return DatabaseClaim{}, ErrDatabaseTokenInvalid
	}
	org, err := uuid.FromBytes(raw[:16])
	if err != nil || org == uuid.Nil {
		return DatabaseClaim{}, ErrDatabaseTokenInvalid
	}
	return s.redeem(ctx, org, raw[16:], clientUser, "")
}

// redeem checks the token of org whose secret is secret. An Oracle token
// is redeemed with its route ("" for other tokens): the client gave no
// user name of its own, the route gave the gateway the token's.
func (s *Service) redeem(ctx context.Context, org uuid.UUID, secret []byte, clientUser, route string) (DatabaseClaim, error) {
	digest := sha256.Sum256(secret)
	c := DatabaseClaim{Org: org}
	var userID uuid.UUID
	var asset, account string
	now := s.now()
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `UPDATE database_tokens t SET last_used_at = $3
			FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE t.org_id = $1 AND t.token_hash = $2 AND t.revoked_at IS NULL AND t.expires_at > $3
			AND coalesce(t.oracle_route, '') = $4
			AND ac.org_id = t.org_id AND ac.id = t.account_id
			RETURNING t.id, t.user_id, t.account_id, a.name, ac.username, t.confirmed`, org, digest[:], now, route).
			Scan(&c.Token, &userID, &c.Account, &asset, &account, &c.Confirmed)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return DatabaseClaim{}, ErrDatabaseTokenInvalid
	} else if err != nil {
		return DatabaseClaim{}, err
	}
	u, err := s.iam.GetUser(ctx, userID)
	if errors.Is(err, iam.ErrNotFound) {
		return DatabaseClaim{}, ErrDatabaseTokenInvalid
	} else if err != nil {
		return DatabaseClaim{}, err
	}
	if u.Status != "active" || (route == "" && !sameClientUser(clientUser, u.Username, account, asset)) {
		return DatabaseClaim{}, ErrDatabaseTokenInvalid
	}
	c.User = u
	return c, nil
}

// sameClientUser reports whether a client's user name is that of user,
// account and asset. The asset is named case-insensitively, as everywhere
// else; the user and the account exactly.
func sameClientUser(clientUser, user, account, asset string) bool {
	got := clientUser
	if i := strings.LastIndexByte(got, '@'); i >= 0 {
		got = got[:i] + strings.ToLower(got[i:])
	}
	want := ClientUser(user, account, strings.ToLower(asset))
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// ClientUserOf reports whether clientUser, the user name a database client
// gave, names user and account of org (the SQL workbench, ADR-0073).
func (s *Service) ClientUserOf(ctx context.Context, org, account uuid.UUID, user iam.User, clientUser string) (bool, error) {
	var asset, username string
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT a.name, ac.username FROM accounts ac JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			WHERE ac.org_id = $1 AND ac.id = $2`, org, account).Scan(&asset, &username)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return sameClientUser(clientUser, user.Username, username, asset), nil
}
