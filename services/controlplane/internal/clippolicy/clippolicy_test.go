// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package clippolicy

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/su2626/bastionos/services/controlplane/internal/access"
	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/inventory"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func TestNormalize(t *testing.T) {
	ok := Input{Name: "copy", Priority: 10, Operations: []string{OpCopy}, Action: ActionAllow, CopyMaxChars: 100}
	if err := Check(ok); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Input){
		"no operation":      func(in *Input) { in.Operations = nil },
		"unknown operation": func(in *Input) { in.Operations = []string{"cut"} },
		"unknown action":    func(in *Input) { in.Action = "maybe" },
		"over the limit":    func(in *Input) { in.CopyMaxChars = MaxChars + 1 },
		"negative":          func(in *Input) { in.UploadMaxBytes = -1 },
		"priority":          func(in *Input) { in.Priority = 0 },
		"users and a filter": func(in *Input) {
			in.Users = []uuid.UUID{uuid.New()}
			in.UserFilter = access.Filter{{Attr: "group", Op: "equals", Values: []string{"x"}}}
		},
		"asset attr on user": func(in *Input) { in.UserFilter = access.Filter{{Attr: "name", Op: "equals", Values: []string{"x"}}} },
	} {
		in := ok
		mod(&in)
		if err := Check(in); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p, _ := Input{Name: "no", Priority: 1, Operations: []string{OpPaste, OpCopy}, Action: ActionDeny, PasteMaxChars: 5}.normalize()
	if p.PasteMaxChars != 0 || p.Operations[0] != OpCopy || !p.Everyone {
		t.Fatalf("a refusal: %+v", p)
	}
}

func TestDecide(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	d := Decide([]Policy{
		{ID: a, Operations: []string{OpPaste}, Action: ActionDeny},
		{ID: b, Operations: []string{OpCopy, OpPaste}, Action: ActionAllow, CopyMaxChars: 10, DownloadMaxBytes: 99, PasteMaxChars: 7},
	})
	if !d.Paste.Decided || d.Paste.Allowed || d.Paste.Policy != a {
		t.Errorf("paste: %+v", d.Paste)
	}
	if !d.Copy.Allowed || d.Copy.MaxChars != 10 || d.Copy.MaxBytes != 99 || d.Copy.Policy != b {
		t.Errorf("copy: %+v", d.Copy)
	}
	if none := Decide(nil); none.Copy.Decided || none.Paste.Decided {
		t.Error("no policy decides nothing")
	}
}

func TestStored(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := ids.CreateMember(ctx, acme.ID, iam.UserCreate{Username: "bob", DisplayName: "Bob"})
	if err != nil {
		t.Fatal(err)
	}
	inv := inventory.New(db)
	win, err := inv.CreateAsset(ctx, acme.ID, inventory.AssetCreate{Name: "win-01", Address: "10.0.0.9", Platform: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	admin, err := inv.CreateAccount(ctx, acme.ID, win.ID, inventory.AccountCreate{Username: "Administrator", CredentialType: inventory.CredentialPassword})
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	create := func(in Input) Policy {
		t.Helper()
		var p Policy
		if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) (err error) { p, err = CreateTx(ctx, tx, acme.ID, in); return err }); err != nil {
			t.Fatal(err)
		}
		return p
	}
	create(Input{Name: "no paste on windows", Priority: 10, Operations: []string{OpPaste}, Action: ActionDeny,
		AssetFilter: access.Filter{{Attr: access.AttrPlatform, Op: access.OpEquals, Values: []string{"Windows"}}}})
	allow := create(Input{Name: "short copies", Priority: 20, Operations: []string{OpCopy, OpPaste}, Action: ActionAllow,
		Users: []uuid.UUID{bob.ID}, CopyMaxChars: 500, AccountNames: []string{"administrator"}})
	decide := func() Decision {
		t.Helper()
		var d Decision
		if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) (err error) { d, err = DecideTx(ctx, tx, acme.ID, bob.ID, admin.ID); return err }); err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := decide()
	if !d.Paste.Decided || d.Paste.Allowed || !d.Copy.Allowed || d.Copy.MaxChars != 500 || d.Copy.Policy != allow.ID {
		t.Fatalf("decision: %+v", d)
	}
	list, _, err := s.List(ctx, acme.ID, "", iam.Page{Limit: 10})
	if err != nil || len(list) != 2 || list[0].Priority != 10 {
		t.Fatalf("list: %v %v", list, err)
	}
	if err := s.Delete(ctx, acme.ID, allow.ID); err != nil {
		t.Fatal(err)
	}
	if d := decide(); d.Copy.Decided {
		t.Fatalf("copy decided after the delete: %+v", d)
	}
	dup := Input{Name: "No paste on Windows", Priority: 1, Operations: []string{OpCopy}, Action: ActionDeny}
	if err := db.InOrg(ctx, acme.ID, func(tx pgx.Tx) error { _, err := CreateTx(ctx, tx, acme.ID, dup); return err }); !errors.Is(err, iam.ErrConflict) {
		t.Fatalf("a name taken regardless of case: %v", err)
	}
}
