// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package connect

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/libs/go/platform/o5logon"
)

// Tokens of Oracle's thin clients (ADR-0110). An Oracle client names the
// service it connects to before it signs in; the gateway routes with it,
// then checks the password, the token, with its verifier as an Oracle
// server does (O5LOGON). So an Oracle token is:
//   - its route, the service name bastion_<organization><random> the
//     client connects to, which finds the organization and the token;
//   - its secret, the password: bdt_ and 18 random bytes, 28 characters,
//     short enough for clients that refuse passwords over 30 bytes.

// oracleRoutePrefix starts every route.
const oracleRoutePrefix = "bastion_"

// routeEncoding is lower-case base32, as service names are compared
// case-insensitively.
var routeEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// oracleServiceName is a service name of a database: what Oracle accepts
// in a connect descriptor without quoting.
var oracleServiceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.$#-]{0,127}$`)

// oracleRoute is the shape of a route: the organization's 16 bytes and 10
// random ones, in base32.
var oracleRoute = regexp.MustCompile(`^bastion_[a-z2-7]{42}$`)

// oracleToken is a new Oracle token.
type oracleToken struct {
	route, token string
	secret       []byte
	salt, key    []byte
}

func newOracleToken(org uuid.UUID) (*oracleToken, error) {
	random := make([]byte, 10)
	secret := make([]byte, 18)
	salt := make([]byte, 16)
	for _, b := range [][]byte{random, secret, salt} {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
	}
	t := &oracleToken{
		route:  oracleRoutePrefix + routeEncoding.EncodeToString(append(org[:], random...)),
		token:  DatabaseTokenPrefix + base64.RawURLEncoding.EncodeToString(secret),
		secret: secret, salt: salt,
	}
	var err error
	if t.key, err = o5logon.Key12C(t.token, salt, o5logon.Iterations); err != nil {
		return nil, err
	}
	return t, nil
}

// routeOrg returns the organization of a route.
func routeOrg(route string) (uuid.UUID, bool) {
	route = strings.ToLower(route)
	if !oracleRoute.MatchString(route) {
		return uuid.Nil, false
	}
	raw, err := routeEncoding.DecodeString(strings.TrimPrefix(route, oracleRoutePrefix))
	if err != nil || len(raw) != 26 {
		return uuid.Nil, false
	}
	org, err := uuid.FromBytes(raw[:16])
	return org, err == nil && org != uuid.Nil
}

// OracleRoute is what a route stands for, which the gateway needs before
// the client signs in: the server, the account, the token's verifier.
type OracleRoute struct {
	// User is the user name of the token, user#account@asset.
	User     string
	Address  string
	Port     int
	Service  string
	Username string
	Salt     []byte
	Key      []byte
}

// ErrOracleRouteUnknown means no valid token has the route.
var ErrOracleRouteUnknown = errors.New("unknown Oracle route")

// FindOracleRoute returns what route stands for, while its token is valid
// and its user active. The access decision is made after the sign-in,
// when the token is redeemed.
func (s *Service) FindOracleRoute(ctx context.Context, route string) (OracleRoute, error) {
	org, ok := routeOrg(route)
	if !ok {
		return OracleRoute{}, ErrOracleRouteUnknown
	}
	var rt OracleRoute
	var asset string
	var user uuid.UUID
	err := s.db.InOrg(ctx, org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT t.user_id, a.name, a.address, p.port, t.oracle_service, ac.username, t.oracle_verifier_salt, t.oracle_verifier_key
			FROM database_tokens t JOIN accounts ac ON ac.org_id = t.org_id AND ac.id = t.account_id
			JOIN assets a ON a.org_id = ac.org_id AND a.id = ac.asset_id
			JOIN asset_protocols p ON p.org_id = a.org_id AND p.asset_id = a.id AND p.protocol = $3
			WHERE t.org_id = $1 AND t.oracle_route = $2 AND t.revoked_at IS NULL AND t.expires_at > $4`,
			org, strings.ToLower(route), ProtocolOracle, s.now()).
			Scan(&user, &asset, &rt.Address, &rt.Port, &rt.Service, &rt.Username, &rt.Salt, &rt.Key)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return OracleRoute{}, ErrOracleRouteUnknown
	} else if err != nil {
		return OracleRoute{}, err
	}
	u, err := s.iam.GetUser(ctx, user)
	if err != nil || u.Status != "active" {
		return OracleRoute{}, ErrOracleRouteUnknown
	}
	rt.User = ClientUser(u.Username, rt.Username, asset)
	return rt, nil
}

// RedeemOracleToken checks the token a client signed in with to route, as
// RedeemDatabaseToken does.
func (s *Service) RedeemOracleToken(ctx context.Context, route, token string) (DatabaseClaim, error) {
	org, ok := routeOrg(route)
	rest, prefixed := strings.CutPrefix(token, DatabaseTokenPrefix)
	if !ok || !prefixed {
		return DatabaseClaim{}, ErrDatabaseTokenInvalid
	}
	secret, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(secret) != 18 {
		return DatabaseClaim{}, ErrDatabaseTokenInvalid
	}
	return s.redeem(ctx, org, secret, "", strings.ToLower(route))
}
