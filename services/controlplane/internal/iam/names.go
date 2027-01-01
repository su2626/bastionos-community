// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package iam

import (
	"context"
	"errors"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"
)

// letters are those that carry no removable accent.
var letters = strings.NewReplacer("ß", "ss", "ẞ", "SS", "æ", "ae", "Æ", "AE", "œ", "oe", "Œ", "OE", "ø", "o", "Ø", "O",
	"đ", "d", "Đ", "D", "ð", "d", "Ð", "D", "þ", "th", "Þ", "TH", "ł", "l", "Ł", "L", "ı", "i")

// FoldAccents writes the accented Latin letters of s without their accents:
// names of users and groups are ASCII here, those of a directory are not.
// Active Directory itself holds "Hélène" and "helene" for one account name.
func FoldAccents(s string) string {
	ascii := true
	for i := range len(s) {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, norm.NFD.String(letters.Replace(s)))
}

// FoldUsername is the form a username is looked up in: lower case, without
// accents or surrounding spaces.
func FoldUsername(s string) string { return normalizeUsername(FoldAccents(s)) }

// CanonicalUsername returns the username that typed signs in as. A user of
// an Active Directory may type their name as Windows takes it,
// name@domain or DOMAIN\name (ADR-0030, amended 2026-12-30); a plain username
// is returned folded. A Windows form is resolved across organizations by
// bastionos_user_by_alias, which returns the one account it belongs to, or
// nothing when it is nobody's or claimed by two organizations: such a name
// must bind a sign-in to no directory, so it then returns the empty string.
func (s *Store) CanonicalUsername(ctx context.Context, typed string) (string, error) {
	name := FoldUsername(typed)
	if len(name) > 512 {
		return name, nil
	}
	domain, user, down := strings.Cut(name, `\`)
	principal := ""
	if !down {
		i := strings.LastIndexByte(name, '@')
		if i <= 0 {
			return name, nil // a plain username, not a Windows form
		}
		principal, user, domain = name, name[:i], name[i+1:]
	}
	out := ""
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		var id *uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT bastionos_user_by_alias($1, $2, $3)", principal, user, domain).Scan(&id); err != nil || id == nil {
			return err
		}
		err := tx.QueryRow(ctx, "SELECT username FROM users WHERE id = $1", *id).Scan(&out)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return out, err
}
