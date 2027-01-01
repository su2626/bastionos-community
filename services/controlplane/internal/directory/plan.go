// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

// LinkedUser is a BastionOS user linked to an entry of the directory.
type LinkedUser struct {
	ExternalID     string
	UserID         uuid.UUID
	Username       string
	DisplayName    string
	Email          string
	Status         string
	DisabledBySync bool
	DN             string
	// Adopt marks a user a deleted directory released (ADR-0115): the
	// run links them again rather than refreshing a link.
	Adopt bool
}

// LinkedGroup is a directory group BastionOS knows, mapped to a BastionOS
// group or not (GroupID nil).
type LinkedGroup struct {
	ID         uuid.UUID
	ExternalID string
	DN         string
	Name       string
	GroupID    *uuid.UUID
	Present    bool
}

// Pair is a group membership.
type Pair struct{ Group, User uuid.UUID }

// State is what BastionOS holds for one directory.
type State struct {
	Users  map[string]LinkedUser  // by external ID
	Groups map[string]LinkedGroup // by external ID
	// Memberships are the directory-sourced memberships of linked users.
	Memberships map[Pair]bool
	// TakenUsernames are usernames already in use, among those the
	// snapshot would create or rename to.
	TakenUsernames map[string]bool
	// GroupNames maps lower-case names of the organization's groups to
	// their IDs.
	GroupNames map[string]uuid.UUID
	// ReleasedGroups maps external IDs of groups a deleted directory fed
	// to the BastionOS group they fed, for a group not yet known here
	// (ADR-0115).
	ReleasedGroups map[string]uuid.UUID
}

// Conflict is something a run could not do, and why.
type Conflict struct {
	Code    string `json:"code"`
	Subject string `json:"subject"`
}

// Conflict codes.
const (
	ConflictMissingID        = "MISSING_ID"
	ConflictDuplicateID      = "DUPLICATE_ID"
	ConflictInvalidUsername  = "INVALID_USERNAME"
	ConflictDuplicateName    = "DUPLICATE_USERNAME"
	ConflictUsernameTaken    = "USERNAME_TAKEN"
	ConflictUsernameChanged  = "USERNAME_CHANGED"
	ConflictInvalidGroupName = "INVALID_GROUP_NAME"
	ConflictGroupNameTaken   = "GROUP_NAME_TAKEN"
	ConflictLastAdmin        = "LAST_ADMIN"
)

// NewUser is a directory user to create and link.
type NewUser struct {
	ExternalID  string
	DN          string
	Username    string
	DisplayName string
	Email       string
	Principal   string
}

// UserChange updates a linked user: its profile when DisplayName or Email
// is set, and the link (DN, seen) always.
type UserChange struct {
	ExternalID  string
	UserID      uuid.UUID
	DN          string
	DisplayName *string
	Email       *string
	// Username is the new name of a user the directory renamed.
	Username  *string
	Principal string
	// Adopt links a user a deleted directory released, with the flag of
	// that link.
	Adopt          bool
	DisabledBySync bool
}

// GroupChange creates or refreshes the link of a directory group, and
// creates its BastionOS group when CreateName is set.
type GroupChange struct {
	ExternalID string
	DN         string
	Name       string
	New        bool       // no link yet
	CreateName string     // create a BastionOS group of this name
	GroupID    *uuid.UUID // mapped group, when there is one
}

// AddMember is a membership to add, by external IDs: the user or the group
// may be created by the same run.
type AddMember struct{ GroupExt, UserExt string }

// Plan is the difference between the directory and BastionOS.
type Plan struct {
	Create        []NewUser
	Update        []UserChange
	Disable       []uuid.UUID
	Enable        []uuid.UUID
	Groups        []GroupChange
	GoneGroups    []uuid.UUID // directory_groups.id no longer in the directory
	AddMembers    []AddMember
	RemoveMembers []Pair
	Conflicts     []Conflict
	// Guard is set when the run would disable too many users at once.
	Guard string
}

// Counts summarizes a plan, for the run record and the console.
type Counts struct {
	UsersSeen      int `json:"users_seen"`
	GroupsSeen     int `json:"groups_seen"`
	Created        int `json:"created"`
	Updated        int `json:"updated"`
	Disabled       int `json:"disabled"`
	Enabled        int `json:"enabled"`
	GroupsCreated  int `json:"groups_created"`
	GroupsLinked   int `json:"groups_linked"`
	MembersAdded   int `json:"members_added"`
	MembersRemoved int `json:"members_removed"`
	Conflicts      int `json:"conflicts"`
}

// Counts returns the summary of p for a snapshot of users and groups.
func (p Plan) Counts(snap Snapshot) Counts {
	c := Counts{UsersSeen: len(snap.Users), GroupsSeen: len(snap.Groups), Created: len(p.Create),
		Disabled: len(p.Disable), Enabled: len(p.Enable), MembersAdded: len(p.AddMembers),
		MembersRemoved: len(p.RemoveMembers), Conflicts: len(p.Conflicts)}
	for _, u := range p.Update {
		if u.DisplayName != nil || u.Email != nil || u.Username != nil {
			c.Updated++
		}
	}
	for _, g := range p.Groups {
		if g.CreateName != "" {
			c.GroupsCreated++
		}
		if g.New {
			c.GroupsLinked++
		}
	}
	return c
}

// Mass-disable guard: a run that would disable more than this share of the
// linked active users, and more than guardMin of them, stops unless forced.
// An empty answer from the directory, a wrong filter or a moved OU look
// exactly like everybody leaving.
const (
	guardMin   = 10
	guardShare = 0.5
)

var (
	usernameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,127}$`)
	groupNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$`)
	badGroupRE  = regexp.MustCompile(`[^A-Za-z0-9 ._-]+`)
)

// cleanText drops control characters and trims to limit runes.
func cleanText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > limit {
		s = strings.TrimSpace(string([]rune(s)[:limit]))
	}
	return s
}

// cleanEmail keeps an address iam accepts, and drops anything else: a bad
// e-mail in the directory must not keep the user out.
func cleanEmail(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 320 {
		return ""
	}
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return ""
	}
	return s
}

// GroupName turns a directory group name into a BastionOS group name
// (accents dropped, anything else that has no place in one a dash), or
// "" when nothing usable is left.
func GroupName(s string) string {
	s = badGroupRE.ReplaceAllString(iam.FoldAccents(cleanText(s, 256)), "-")
	s = strings.TrimLeft(s, " ._-")
	if len(s) > 128 {
		s = s[:128]
	}
	s = strings.TrimRight(s, " ")
	if !groupNameRE.MatchString(s) {
		return ""
	}
	return s
}

// Username normalizes a directory username, or returns "" when BastionOS
// cannot use it.
func Username(s string) string {
	s = iam.FoldUsername(s)
	if !usernameRE.MatchString(s) {
		return ""
	}
	return s
}

// Principal normalizes a userPrincipalName like a typed username, or
// returns "" when it is not one.
func Principal(s string) string {
	s = iam.FoldUsername(s)
	if i := strings.LastIndexByte(s, '@'); i <= 0 || i == len(s)-1 || len(s) > 512 || strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}

// MakePlan compares a snapshot with the state. createGroups says whether a
// directory group without a BastionOS group gets one; force lifts the
// mass-disable guard.
func MakePlan(snap Snapshot, st State, createGroups, force bool) Plan {
	var p Plan
	conflict := func(code, subject string) { p.Conflicts = append(p.Conflicts, Conflict{Code: code, Subject: subject}) }

	// Users: the eligible ones (present, enabled, with a usable identity)
	// by external ID, and how group members name them.
	eligible := map[string]bool{}
	seen := map[string]bool{}
	byDN := map[string]string{}
	byUID := map[string]string{}
	names := map[string]bool{}
	for _, e := range snap.Users {
		subject := e.DN
		if e.ExternalID == "" {
			conflict(ConflictMissingID, subject)
			continue
		}
		if seen[e.ExternalID] {
			conflict(ConflictDuplicateID, subject)
			continue
		}
		seen[e.ExternalID] = true
		linked, isLinked := st.Users[e.ExternalID]
		username := Username(e.Username)
		if !isLinked {
			if e.Disabled {
				continue // never brought in while disabled
			}
			switch {
			case username == "":
				conflict(ConflictInvalidUsername, subject)
				continue
			case names[username]:
				conflict(ConflictDuplicateName, subject)
				continue
			case st.TakenUsernames[username]:
				conflict(ConflictUsernameTaken, subject)
				continue
			}
			names[username] = true
			display := cleanText(e.DisplayName, 200)
			if display == "" {
				display = username
			}
			p.Create = append(p.Create, NewUser{ExternalID: e.ExternalID, DN: e.DN, Username: username,
				DisplayName: display, Email: cleanEmail(e.Email), Principal: Principal(e.Principal)})
		} else {
			ch := UserChange{ExternalID: e.ExternalID, UserID: linked.UserID, DN: e.DN, Adopt: linked.Adopt, DisabledBySync: linked.DisabledBySync,
				Principal: Principal(e.Principal)}
			if username != "" && username != linked.Username {
				// Renamed in the directory. A name freed by this very run is
				// taken at the next one.
				if names[username] || st.TakenUsernames[username] {
					conflict(ConflictUsernameChanged, subject)
				} else {
					names[username] = true
					ch.Username = &username
				}
			}
			display := cleanText(e.DisplayName, 200)
			if display == "" {
				display = linked.Username
			}
			if display != linked.DisplayName {
				ch.DisplayName = &display
			}
			if email := cleanEmail(e.Email); email != linked.Email {
				ch.Email = &email
			}
			p.Update = append(p.Update, ch)
			switch {
			case e.Disabled && linked.Status == iam.StatusActive:
				p.Disable = append(p.Disable, linked.UserID)
			case !e.Disabled && linked.Status == iam.StatusDisabled && linked.DisabledBySync:
				p.Enable = append(p.Enable, linked.UserID)
			}
		}
		if e.Disabled {
			continue
		}
		eligible[e.ExternalID] = true
		byDN[e.DN] = e.ExternalID
		uidName := strings.ToLower(strings.TrimSpace(e.Username))
		if uidName != "" {
			byUID[uidName] = e.ExternalID
		}
	}
	active := 0
	for ext, u := range st.Users {
		if u.Status == iam.StatusActive {
			active++
			if !seen[ext] && !u.Adopt {
				p.Disable = append(p.Disable, u.UserID)
			}
		}
	}
	if n := len(p.Disable); !force && n > guardMin && float64(n) > guardShare*float64(active) {
		p.Guard = "MASS_DISABLE"
	}
	if !force && len(snap.Users) == 0 && active > 0 {
		p.Guard = "EMPTY_RESULT"
	}

	// Groups.
	groupByDN := map[string]*GroupEntry{}
	groupByExt := map[string]*GroupEntry{}
	groupSeen := map[string]bool{}
	mapped := map[string]*uuid.UUID{} // external ID -> BastionOS group, or nil when created by this run
	willCreate := map[string]bool{}
	taken := map[string]bool{}
	for i := range snap.Groups {
		g := &snap.Groups[i]
		if g.ExternalID == "" {
			conflict(ConflictMissingID, g.DN)
			continue
		}
		if groupSeen[g.ExternalID] {
			conflict(ConflictDuplicateID, g.DN)
			continue
		}
		groupSeen[g.ExternalID] = true
		groupByDN[g.DN] = g
		groupByExt[g.ExternalID] = g
		name := cleanText(g.Name, 256)
		link, known := st.Groups[g.ExternalID]
		ch := GroupChange{ExternalID: g.ExternalID, DN: g.DN, Name: name, New: !known}
		switch {
		case known && link.GroupID != nil:
			ch.GroupID = link.GroupID
			mapped[g.ExternalID] = link.GroupID
		case !known && st.ReleasedGroups[g.ExternalID] != uuid.Nil:
			gid := st.ReleasedGroups[g.ExternalID]
			ch.GroupID = &gid
			mapped[g.ExternalID] = &gid
		case createGroups:
			bname := GroupName(name)
			lower := strings.ToLower(bname)
			switch {
			case bname == "":
				conflict(ConflictInvalidGroupName, g.DN)
			case taken[lower]:
				conflict(ConflictGroupNameTaken, g.DN)
			default:
				if _, exists := st.GroupNames[lower]; exists {
					// Never adopt an existing group silently: an
					// administrator maps it.
					conflict(ConflictGroupNameTaken, g.DN)
				} else {
					ch.CreateName = bname
					taken[lower] = true
					willCreate[g.ExternalID] = true
					mapped[g.ExternalID] = nil
				}
			}
		}
		p.Groups = append(p.Groups, ch)
	}
	for ext, link := range st.Groups {
		if link.Present && !groupSeen[ext] {
			p.GoneGroups = append(p.GoneGroups, link.ID)
		}
	}
	sort.Slice(p.GoneGroups, func(i, j int) bool { return p.GoneGroups[i].String() < p.GoneGroups[j].String() })

	// Memberships: users reached from each mapped group, through nested
	// groups when members are DNs.
	// A breadth-first walk per group: nesting may loop, and a group reached
	// twice counts once.
	reach := func(g *GroupEntry) map[string]bool {
		out := map[string]bool{}
		if g == nil {
			return out
		}
		visited := map[string]bool{g.ExternalID: true}
		queue := []*GroupEntry{g}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, m := range cur.Members {
				if snap.MemberByUID {
					if ext, ok := byUID[m]; ok {
						out[ext] = true
					}
					continue
				}
				if ext, ok := byDN[m]; ok {
					out[ext] = true
				} else if sub, ok := groupByDN[m]; ok && !visited[sub.ExternalID] {
					visited[sub.ExternalID] = true
					queue = append(queue, sub)
				}
			}
		}
		return out
	}
	want := map[Pair]bool{}
	gexts := make([]string, 0, len(mapped))
	for ext := range mapped {
		gexts = append(gexts, ext)
	}
	sort.Strings(gexts)
	for _, gext := range gexts {
		gid := mapped[gext]
		users := reach(groupByExt[gext])
		uexts := make([]string, 0, len(users))
		for u := range users {
			if eligible[u] {
				uexts = append(uexts, u)
			}
		}
		sort.Strings(uexts)
		for _, uext := range uexts {
			linked, isLinked := st.Users[uext]
			if gid != nil && isLinked {
				pair := Pair{Group: *gid, User: linked.UserID}
				want[pair] = true
				if st.Memberships[pair] {
					continue
				}
			}
			p.AddMembers = append(p.AddMembers, AddMember{GroupExt: gext, UserExt: uext})
		}
	}
	pairs := make([]Pair, 0, len(st.Memberships))
	for pair := range st.Memberships {
		if !want[pair] {
			pairs = append(pairs, pair)
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].Group != pairs[j].Group {
			return pairs[i].Group.String() < pairs[j].Group.String()
		}
		return pairs[i].User.String() < pairs[j].User.String()
	})
	p.RemoveMembers = pairs
	return p
}
