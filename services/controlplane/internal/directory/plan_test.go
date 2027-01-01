// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package directory

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
)

func emptyState() State {
	return State{Users: map[string]LinkedUser{}, Groups: map[string]LinkedGroup{}, Memberships: map[Pair]bool{},
		TakenUsernames: map[string]bool{}, GroupNames: map[string]uuid.UUID{}}
}

func codes(p Plan) []string {
	var out []string
	for _, c := range p.Conflicts {
		out = append(out, c.Code+" "+c.Subject)
	}
	return out
}

func TestPlanCreatesUsersGroupsAndNestedMemberships(t *testing.T) {
	snap := Snapshot{
		Users: []Entry{
			{ExternalID: "u1", DN: "uid=alice,ou=people,dc=ex", Username: "Alice", DisplayName: "Alice A", Email: "alice@ex.org"},
			{ExternalID: "u2", DN: "uid=bob,ou=people,dc=ex", Username: "bob", Email: "not an address"},
			{ExternalID: "u3", DN: "uid=carol,ou=people,dc=ex", Username: "carol", Disabled: true},
			{ExternalID: "u4", DN: "uid=has space,ou=people,dc=ex", Username: "has space"},
			{ExternalID: "", DN: "uid=noid,ou=people,dc=ex", Username: "noid"},
			{ExternalID: "u5", DN: "uid=dave,ou=people,dc=ex", Username: "dave"},
		},
		Groups: []GroupEntry{
			{ExternalID: "g-ops", DN: "cn=ops,ou=groups,dc=ex", Name: "ops", Members: []string{"uid=alice,ou=people,dc=ex", "cn=dba,ou=groups,dc=ex"}},
			{ExternalID: "g-dba", DN: "cn=dba,ou=groups,dc=ex", Name: "dba", Members: []string{"uid=bob,ou=people,dc=ex", "uid=carol,ou=people,dc=ex", "cn=ops,ou=groups,dc=ex"}},
			{ExternalID: "g-admins", DN: "cn=admins,ou=groups,dc=ex", Name: "Admins", Members: []string{"uid=dave,ou=people,dc=ex"}},
			{ExternalID: "g-odd", DN: "cn=*,ou=groups,dc=ex", Name: "***"},
		},
	}
	st := emptyState()
	st.TakenUsernames["dave"] = true
	st.GroupNames["admins"] = uuid.New() // a manual group of the same name
	p := MakePlan(snap, st, true, false)

	var created []string
	for _, c := range p.Create {
		created = append(created, c.Username+"|"+c.DisplayName+"|"+c.Email)
	}
	want := []string{"alice|Alice A|alice@ex.org", "bob|bob|"}
	if len(created) != len(want) || created[0] != want[0] || created[1] != want[1] {
		t.Fatalf("created = %q, want %q", created, want)
	}
	wantConflicts := map[string]bool{
		"INVALID_USERNAME uid=has space,ou=people,dc=ex": true,
		"MISSING_ID uid=noid,ou=people,dc=ex":            true,
		"USERNAME_TAKEN uid=dave,ou=people,dc=ex":        true,
		"GROUP_NAME_TAKEN cn=admins,ou=groups,dc=ex":     true,
		"INVALID_GROUP_NAME cn=*,ou=groups,dc=ex":        true,
	}
	got := codes(p)
	if len(got) != len(wantConflicts) {
		t.Fatalf("conflicts = %q", got)
	}
	for _, c := range got {
		if !wantConflicts[c] {
			t.Errorf("unexpected conflict %q", c)
		}
	}
	// ops and dba are created; admins is not (name taken), odd neither.
	var made []string
	for _, g := range p.Groups {
		if g.CreateName != "" {
			made = append(made, g.CreateName)
		}
	}
	if len(made) != 2 || made[0] != "ops" || made[1] != "dba" {
		t.Fatalf("groups created = %q", made)
	}
	// ops = alice + (dba = bob, carol disabled, ops again: a cycle); dba =
	// bob + ops (alice). Carol is disabled: no membership.
	members := map[string]bool{}
	for _, m := range p.AddMembers {
		members[m.GroupExt+"/"+m.UserExt] = true
	}
	for _, m := range []string{"g-ops/u1", "g-ops/u2", "g-dba/u1", "g-dba/u2"} {
		if !members[m] {
			t.Errorf("missing membership %s in %v", m, members)
		}
	}
	if len(members) != 4 {
		t.Errorf("memberships = %v", members)
	}
}

func TestPlanDisablesGoneUsersAndEnablesReturningOnes(t *testing.T) {
	gone, back, manual, stay := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	st := emptyState()
	st.Users["x-gone"] = LinkedUser{ExternalID: "x-gone", UserID: gone, Username: "gone", DisplayName: "gone", Status: iam.StatusActive}
	st.Users["x-back"] = LinkedUser{ExternalID: "x-back", UserID: back, Username: "back", DisplayName: "back", Status: iam.StatusDisabled, DisabledBySync: true}
	st.Users["x-manual"] = LinkedUser{ExternalID: "x-manual", UserID: manual, Username: "manual", DisplayName: "manual", Status: iam.StatusDisabled}
	st.Users["x-stay"] = LinkedUser{ExternalID: "x-stay", UserID: stay, Username: "stay", DisplayName: "Old", Email: "old@ex.org", Status: iam.StatusActive}
	snap := Snapshot{Users: []Entry{
		{ExternalID: "x-back", DN: "uid=back", Username: "back", DisplayName: "back"},
		{ExternalID: "x-manual", DN: "uid=manual", Username: "manual", DisplayName: "manual"},
		{ExternalID: "x-stay", DN: "uid=stay", Username: "renamed", DisplayName: "New", Email: ""},
	}}
	p := MakePlan(snap, st, true, false)
	if len(p.Disable) != 1 || p.Disable[0] != gone {
		t.Errorf("disable = %v, want the gone user", p.Disable)
	}
	if len(p.Enable) != 1 || p.Enable[0] != back {
		t.Errorf("enable = %v, want only the user the sync had disabled", p.Enable)
	}
	var stayChange *UserChange
	for i := range p.Update {
		if p.Update[i].UserID == stay {
			stayChange = &p.Update[i]
		}
	}
	if stayChange == nil || stayChange.DisplayName == nil || *stayChange.DisplayName != "New" || stayChange.Email == nil || *stayChange.Email != "" {
		t.Errorf("update of the staying user = %+v", stayChange)
	}
	if stayChange == nil || stayChange.Username == nil || *stayChange.Username != "renamed" || len(p.Conflicts) != 0 {
		t.Errorf("rename = %+v, conflicts %q", stayChange, codes(p))
	}
	// Renamed to a name taken here: reported, not applied.
	st.TakenUsernames["renamed"] = true
	if got := codes(MakePlan(snap, st, true, false)); len(got) != 1 || got[0] != "USERNAME_CHANGED uid=stay" {
		t.Errorf("conflicts = %q", got)
	}
}

func TestPlanGuards(t *testing.T) {
	st := emptyState()
	var snap Snapshot
	for i := range 30 {
		ext := uuid.NewString()
		st.Users[ext] = LinkedUser{ExternalID: ext, UserID: uuid.New(), Username: "u" + ext[:8], Status: iam.StatusActive}
		if i < 10 {
			snap.Users = append(snap.Users, Entry{ExternalID: ext, DN: "uid=" + ext, Username: "u" + ext[:8]})
		}
	}
	if p := MakePlan(snap, st, true, false); p.Guard != "MASS_DISABLE" {
		t.Errorf("20 of 30 disabled: guard = %q", p.Guard)
	}
	if p := MakePlan(snap, st, true, true); p.Guard != "" || len(p.Disable) != 20 {
		t.Errorf("forced: guard = %q, disable %d", p.Guard, len(p.Disable))
	}
	if p := MakePlan(Snapshot{}, st, true, false); p.Guard != "EMPTY_RESULT" {
		t.Errorf("empty answer: guard = %q", p.Guard)
	}
	// Few users: no guard, even if all leave.
	small := emptyState()
	ext := "one"
	small.Users[ext] = LinkedUser{ExternalID: ext, UserID: uuid.New(), Username: "one", Status: iam.StatusActive}
	if p := MakePlan(Snapshot{Users: []Entry{{ExternalID: "two", DN: "uid=two", Username: "two"}}}, small, true, false); p.Guard != "" || len(p.Disable) != 1 {
		t.Errorf("small directory: guard = %q, disable %d", p.Guard, len(p.Disable))
	}
}

func TestPlanKeepsManualMembershipsAndRemovesStaleOnes(t *testing.T) {
	gid, uid, other := uuid.New(), uuid.New(), uuid.New()
	st := emptyState()
	st.Users["a"] = LinkedUser{ExternalID: "a", UserID: uid, Username: "a", DisplayName: "a", Status: iam.StatusActive}
	st.Users["b"] = LinkedUser{ExternalID: "b", UserID: other, Username: "b", DisplayName: "b", Status: iam.StatusActive}
	st.Groups["g"] = LinkedGroup{ID: uuid.New(), ExternalID: "g", DN: "cn=g", Name: "g", GroupID: &gid, Present: true}
	st.Memberships[Pair{gid, uid}] = true
	st.Memberships[Pair{gid, other}] = true
	snap := Snapshot{
		Users:  []Entry{{ExternalID: "a", DN: "uid=a", Username: "a", DisplayName: "a"}, {ExternalID: "b", DN: "uid=b", Username: "b", DisplayName: "b"}},
		Groups: []GroupEntry{{ExternalID: "g", DN: "cn=g", Name: "g", Members: []string{"uid=a"}}},
	}
	p := MakePlan(snap, st, false, false)
	if len(p.AddMembers) != 0 {
		t.Errorf("add = %v, want nothing (already a member)", p.AddMembers)
	}
	if len(p.RemoveMembers) != 1 || p.RemoveMembers[0] != (Pair{gid, other}) {
		t.Errorf("remove = %v, want b only", p.RemoveMembers)
	}
}

func TestPlanMemberUID(t *testing.T) {
	snap := Snapshot{MemberByUID: true,
		Users:  []Entry{{ExternalID: "a", DN: "uid=a", Username: "Alice"}},
		Groups: []GroupEntry{{ExternalID: "g", DN: "cn=g", Name: "g", Members: []string{"alice"}}},
	}
	p := MakePlan(snap, emptyState(), true, false)
	if len(p.AddMembers) != 1 || p.AddMembers[0] != (AddMember{"g", "a"}) {
		t.Errorf("add = %v", p.AddMembers)
	}
}

func TestGroupNameAndUsername(t *testing.T) {
	for in, want := range map[string]string{
		"Domain Admins":      "Domain Admins",
		"  _ops/prod  ":      "ops-prod",
		"équipe réseau":      "equipe reseau",
		"***":                "",
		"SG-Linux.Servers_1": "SG-Linux.Servers_1",
	} {
		if got := GroupName(in); got != want {
			t.Errorf("GroupName(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"JDoe": "jdoe", "j.doe@corp": "j.doe@corp", "Hélène": "helene", "has space": "", "": "", "-x": ""} {
		if got := Username(in); got != want {
			t.Errorf("Username(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEntryParsing(t *testing.T) {
	guid := []byte{0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	ad := Directory{Flavor: FlavorActiveDirectory, IDAttribute: "objectGUID", UsernameAttribute: "sAMAccountName",
		DisplayNameAttribute: "displayName", EmailAttribute: "mail"}
	e := &ldap.Entry{DN: "CN=John Doe, OU=Users,DC=Corp,DC=example", Attributes: []*ldap.EntryAttribute{
		{Name: "objectGUID", Values: []string{string(guid)}, ByteValues: [][]byte{guid}},
		{Name: "sAMAccountName", Values: []string{"JDoe"}, ByteValues: [][]byte{[]byte("JDoe")}},
		{Name: "userAccountControl", Values: []string{"514"}, ByteValues: [][]byte{[]byte("514")}},
	}}
	u := userEntry(ad, e)
	if u.ExternalID != "12345678-9abc-def0-0102-030405060708" {
		t.Errorf("objectGUID = %q", u.ExternalID)
	}
	if !u.Disabled {
		t.Error("userAccountControl 514 is a disabled account")
	}
	if u.DN != "cn=john doe,ou=users,dc=corp,dc=example" {
		t.Errorf("DN = %q", u.DN)
	}

	ranged := &ldap.Entry{DN: "cn=big", Attributes: []*ldap.EntryAttribute{{Name: "member;range=0-1499", Values: []string{"a", "b"}}}}
	if vals, next, ok := rangeOf(ranged, "member"); !ok || next != 1500 || len(vals) != 2 {
		t.Errorf("rangeOf first = %v %d %v", vals, next, ok)
	}
	last := &ldap.Entry{DN: "cn=big", Attributes: []*ldap.EntryAttribute{{Name: "member;range=1500-*", Values: []string{"c"}}}}
	if vals, next, ok := rangeOf(last, "member"); !ok || next != -1 || len(vals) != 1 {
		t.Errorf("rangeOf last = %v %d %v", vals, next, ok)
	}
}

func TestValidate(t *testing.T) {
	base := func() Directory {
		return Directory{Name: "Corp", Flavor: FlavorOpenLDAP, URL: "ldaps://ldap.example.org:636", BindDN: "cn=sync,dc=example",
			UserBaseDN: "ou=people,dc=example", GroupBaseDN: "ou=groups,dc=example", UserFilter: "(objectClass=inetOrgPerson)",
			GroupFilter: "(objectClass=groupOfNames)", IDAttribute: "entryUUID", UsernameAttribute: "uid",
			DisplayNameAttribute: "cn", EmailAttribute: "mail", GroupNameAttribute: "cn", MemberAttribute: "member",
			SyncIntervalMinutes: 60, Status: iam.StatusActive}
	}
	d := base()
	if err := d.validate(); err != nil {
		t.Fatalf("valid directory refused: %v", err)
	}
	for name, mut := range map[string]func(*Directory){
		"plaintext ldap":        func(d *Directory) { d.URL = "ldap://ldap.example.org" },
		"starttls on ldaps":     func(d *Directory) { d.StartTLS = true },
		"path in url":           func(d *Directory) { d.URL = "ldaps://ldap.example.org/dc=x" },
		"credentials in url":    func(d *Directory) { d.URL = "ldaps://u:p@ldap.example.org" },
		"bad filter":            func(d *Directory) { d.UserFilter = "(objectClass=inetOrgPerson" },
		"bad dn":                func(d *Directory) { d.UserBaseDN = "not a dn" },
		"bad attribute":         func(d *Directory) { d.IDAttribute = "entry UUID" },
		"interval too short":    func(d *Directory) { d.SyncIntervalMinutes = 5 },
		"ca that is not a cert": func(d *Directory) { d.CAPEM = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----" },
		"unknown flavor":        func(d *Directory) { d.Flavor = "novell" },
		"plaintext fallback":    func(d *Directory) { d.FallbackURLs = []string{"ldap://ldap2.example.org"} },
		"fallback is primary":   func(d *Directory) { d.FallbackURLs = []string{"LDAPS://ldap.example.org:636"} },
		"repeated fallback":     func(d *Directory) { d.FallbackURLs = []string{"ldaps://b.example.org", "ldaps://b.example.org"} },
		"fallback with path":    func(d *Directory) { d.FallbackURLs = []string{"ldaps://b.example.org/x"} },
		"five fallbacks": func(d *Directory) {
			d.FallbackURLs = []string{"ldaps://b1.example.org", "ldaps://b2.example.org", "ldaps://b3.example.org", "ldaps://b4.example.org", "ldaps://b5.example.org"}
		},
	} {
		d := base()
		mut(&d)
		if err := d.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	d = base()
	d.URL, d.StartTLS = "ldap://ldap.example.org:389", true
	if err := d.validate(); err != nil {
		t.Errorf("ldap:// with StartTLS refused: %v", err)
	}
	d.FallbackURLs = []string{" ldap://ldap2.example.org:389 ", "ldap://10.0.0.3"}
	if err := d.validate(); err != nil || d.FallbackURLs[0] != "ldap://ldap2.example.org:389" {
		t.Errorf("StartTLS fallbacks refused: %v %q", err, d.FallbackURLs)
	}
	d = base()
	d.FallbackURLs = nil
	if err := d.validate(); err != nil || d.FallbackURLs == nil {
		t.Errorf("no fallback: %v %v", err, d.FallbackURLs)
	}
}
