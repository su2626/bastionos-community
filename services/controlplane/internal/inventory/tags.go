// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// MaxTags is the number of tags an asset may carry (migration 0023).
const MaxTags = 20

var tagPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/=-]{0,63}$`)

// NormalizeTag lower-cases and trims a tag and reports whether it is
// valid: 1 to 64 characters of a-z 0-9 . _ - : / =, starting with a
// letter or a digit.
func NormalizeTag(t string) (string, bool) {
	t = strings.ToLower(strings.TrimSpace(t))
	return t, tagPattern.MatchString(t)
}

// normalizeTags returns tags normalized, sorted and without duplicates.
func normalizeTags(tags []string) ([]string, bool) {
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		n, ok := NormalizeTag(t)
		if !ok {
			return nil, false
		}
		out = append(out, n)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out, len(out) <= MaxTags
}

// TagCount is a tag used in an organization and how many assets carry it.
type TagCount struct {
	Tag    string
	Assets int
}

// maxTagList bounds ListTags: suggestions, not an export.
const maxTagList = 500

// ListTags returns the tags of org's assets in alphabetical order, at most
// 500, optionally only those starting with prefix.
func (s *Store) ListTags(ctx context.Context, org uuid.UUID, prefix string) ([]TagCount, error) {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	if len(prefix) > 64 {
		return nil, iam.ErrInvalid
	}
	var out []TagCount
	err := s.inOrg(ctx, org, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT t, count(*) FROM assets a, unnest(a.tags) t
			WHERE a.org_id = $1 AND starts_with(t, $2)
			GROUP BY t ORDER BY t LIMIT $3`, org, prefix, maxTagList)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (TagCount, error) {
			var c TagCount
			return c, r.Scan(&c.Tag, &c.Assets)
		})
		return err
	})
	return out, err
}
