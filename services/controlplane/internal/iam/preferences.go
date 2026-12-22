// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package iam

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Interface themes, web terminal colour themes and languages a user can
// choose (ADR-0015). The first entry of each list is the default.
var (
	UIThemes       = []string{"amber", "slate", "phosphor", "paper", "high-contrast", "classic", "classic-dark"}
	TerminalThemes = []string{
		"bastion", "amber-phosphor", "green-phosphor", "solarized-dark", "solarized-light",
		"gruvbox", "nord", "dracula", "tomorrow-night", "paper", "high-contrast",
	}
	// Locales: "auto" follows the browser.
	Locales = []string{"auto", "fr", "en", "de", "it", "es", "pt"}
)

// Preferences are one user's interface choices.
type Preferences struct {
	UITheme       string
	TerminalTheme string
	Locale        string
	// TerminalSuggestions: the web terminal suggests the rest of the
	// command line while typing (ADR-0041).
	TerminalSuggestions bool
}

// DefaultPreferences are the preferences of a user who never chose.
func DefaultPreferences() Preferences {
	return Preferences{UITheme: UIThemes[0], TerminalTheme: TerminalThemes[0], Locale: Locales[0], TerminalSuggestions: true}
}

// PreferencesUpdate holds the preferences to change; nil fields are kept.
type PreferencesUpdate struct {
	UITheme             *string
	TerminalTheme       *string
	Locale              *string
	TerminalSuggestions *bool
}

func validChoice(v *string, allowed []string) bool { return v == nil || slices.Contains(allowed, *v) }

// GetPreferences returns the preferences of user, or the defaults when it
// never changed them.
func (s *Store) GetPreferences(ctx context.Context, user uuid.UUID) (Preferences, error) {
	var p Preferences
	err := s.db.InSystem(ctx, func(tx pgx.Tx) (err error) {
		p, err = preferences(ctx, tx, user)
		return err
	})
	return p, mapError(err)
}

func preferences(ctx context.Context, tx pgx.Tx, user uuid.UUID) (Preferences, error) {
	p := DefaultPreferences()
	err := tx.QueryRow(ctx, "SELECT ui_theme, terminal_theme, locale, terminal_suggestions FROM user_preferences WHERE user_id = $1", user).
		Scan(&p.UITheme, &p.TerminalTheme, &p.Locale, &p.TerminalSuggestions)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultPreferences(), nil
	}
	return p, err
}

// UpdatePreferences changes the preferences of user and returns all of
// them. Values outside the lists above are ErrInvalid.
func (s *Store) UpdatePreferences(ctx context.Context, user uuid.UUID, up PreferencesUpdate) (Preferences, error) {
	if up == (PreferencesUpdate{}) || !validChoice(up.UITheme, UIThemes) ||
		!validChoice(up.TerminalTheme, TerminalThemes) || !validChoice(up.Locale, Locales) {
		return Preferences{}, ErrInvalid
	}
	// One statement, so concurrent changes of different fields both stay.
	d := DefaultPreferences()
	var p Preferences
	err := s.db.InSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO user_preferences AS p (user_id, ui_theme, terminal_theme, locale, terminal_suggestions, updated_at)
			VALUES ($1, COALESCE($2, $5), COALESCE($3, $6), COALESCE($4, $7), COALESCE($9::boolean, $10::boolean), $8)
			ON CONFLICT (user_id) DO UPDATE SET
				ui_theme = COALESCE($2, p.ui_theme),
				terminal_theme = COALESCE($3, p.terminal_theme),
				locale = COALESCE($4, p.locale),
				terminal_suggestions = COALESCE($9::boolean, p.terminal_suggestions),
				updated_at = $8
			RETURNING ui_theme, terminal_theme, locale, terminal_suggestions`,
			user, up.UITheme, up.TerminalTheme, up.Locale, d.UITheme, d.TerminalTheme, d.Locale, now(),
			up.TerminalSuggestions, d.TerminalSuggestions).
			Scan(&p.UITheme, &p.TerminalTheme, &p.Locale, &p.TerminalSuggestions)
	})
	return p, mapError(err)
}
