// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package workbench

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	mssql "github.com/microsoft/go-mssqldb"
)

// TestMaskedQueryErrorHidesServerMessage checks that what a server says
// of a failed statement never reaches the browser while a masking policy
// applies: the message can quote a masked value in clear.
func TestMaskedQueryErrorHidesServerMessage(t *testing.T) {
	const card = "4111111111111111"
	mk := &masker{}
	for name, tc := range map[string]struct {
		err  error
		code string
	}{
		"postgresql": {&pgconn.PgError{Code: "22P02", Message: `invalid input syntax for type integer: "` + card + `"`,
			Detail: card, Hint: card, Where: card}, "SQLSTATE 22P02"},
		"postgresql raise": {&pgconn.PgError{Code: card[:5] + "x", Message: card}, ""},
		"postgresql code":  {&pgconn.PgError{Code: "41111", Message: card}, "SQLSTATE 41111"},
		"mysql":            {&mysql.MySQLError{Number: 1105, Message: "XPATH syntax error: '~" + card + "'"}, "error 1105"},
		"sqlserver":        {mssql.Error{Number: 245, Message: "Conversion failed when converting the varchar value '" + card + "' to data type int."}, "error 245"},
		"oracle":           {&serverError{msg: "ORA-01722: invalid number " + card, err: errors.New(card)}, ""},
		"wrapped":          {fmt.Errorf("run: %w", &pgconn.PgError{Code: "22012", Message: card}), "SQLSTATE 22012"},
		"driver":           {errors.New("cannot scan " + card), ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := maskedQueryError(tc.err, mk)
			if strings.Contains(got, card) || strings.Contains(got, card[:6]) {
				t.Fatalf("the message relays the value: %q", got)
			}
			if !strings.HasPrefix(got, maskedFailure) {
				t.Fatalf("message = %q, want the hidden one", got)
			}
			if tc.code == "" && got != maskedFailure {
				t.Fatalf("message = %q, want no code", got)
			}
			if tc.code != "" && !strings.HasSuffix(got, "("+tc.code+")") {
				t.Fatalf("message = %q, want code %q", got, tc.code)
			}
			// Without a masking policy the server's message is relayed as before.
			if plain := maskedQueryError(tc.err, nil); plain != queryError(tc.err) || !strings.Contains(plain, card[:5]) {
				t.Fatalf("unmasked message = %q, want %q", plain, queryError(tc.err))
			}
		})
	}
}

// TestMaskedQueryErrorKeepsGatewayMessages checks that the gateway's own
// messages, which quote no data, are still shown.
func TestMaskedQueryErrorKeepsGatewayMessages(t *testing.T) {
	mk := &masker{}
	if got := maskedQueryError(&gatewayError{"refused by a policy"}, mk); got != "refused by a policy" {
		t.Fatalf("gateway message = %q", got)
	}
	if got := maskedQueryError(fmt.Errorf("run: %w", context.Canceled), mk); got != "The query was cancelled." {
		t.Fatalf("cancelled = %q", got)
	}
}
