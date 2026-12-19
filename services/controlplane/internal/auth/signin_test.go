// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package auth

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/signin"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

// Sign-in rules at the sign-in (ADR-0137): a deny is answered like wrong
// credentials, a review holds the session until a reviewer approves it.
func TestSignInRules(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	rules := signin.New(f.db)
	rules.SetNow(func() time.Time { return f.clock })
	f.svc.Rules = rules
	admin, err := f.iam.CreateMember(ctx, store.SystemOrgID, iam.UserCreate{Username: "admin", DisplayName: "Admin"})
	if err != nil {
		t.Fatal(err)
	}
	self := signin.Self{User: admin.ID, Client: signin.ClientConsole, SourceIP: netip.MustParseAddr("10.0.0.1")}

	// Alice may sign in from the office only.
	if _, err := rules.Create(ctx, signin.Input{Name: "office", Priority: 10, Users: []uuid.UUID{f.alice.ID},
		SourceCIDRs: []string{"10.0.0.0/8"}, Action: signin.ActionAllow}, admin, self); err != nil {
		t.Fatal(err)
	}
	deny, err := rules.Create(ctx, signin.Input{Name: "others", Priority: 20, Users: []uuid.UUID{f.alice.ID}, Action: signin.ActionDeny}, admin, self)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.login(t, "alice", alicePassword); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("from outside: %v", err)
	}
	office := Client{Address: "10.1.2.3", UserAgent: "test"}
	if _, p, err := f.svc.Login(ctx, "alice", alicePassword, office); err != nil || p.MFA != MFAComplete {
		t.Fatalf("from the office: %+v %v", p, err)
	}
	// An SSH client is a client of its own: a rule for the console only
	// does not hold it.
	if _, err := rules.Update(ctx, deny.ID, 0, signin.Input{Name: "others", Priority: 20, Users: []uuid.UUID{f.alice.ID},
		Clients: []string{signin.ClientConsole}, Action: signin.ActionDeny}, admin, self); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.Login(ctx, "alice", alicePassword, Client{Address: "192.0.2.10", SSH: true}); err != nil {
		t.Fatalf("ssh client: %v", err)
	}

	// Outside, a reviewer must confirm it instead.
	if _, err := rules.Update(ctx, deny.ID, 0, signin.Input{Name: "others", Priority: 20, Users: []uuid.UUID{f.alice.ID},
		Action: signin.ActionReview, Reviewers: []uuid.UUID{admin.ID}, ReviewMinutes: 5}, admin, self); err != nil {
		t.Fatal(err)
	}
	cookie, p, err := f.svc.Login(ctx, "alice", alicePassword, client)
	if err != nil || p.MFA != MFAApproval || p.Session.SignInReview == nil {
		t.Fatalf("held: %+v %v", p, err)
	}
	if p, err = f.svc.Authenticate(ctx, cookie); err != nil || p.MFA != MFAApproval {
		t.Fatalf("held session: %+v %v", p, err)
	}
	list, _, err := rules.ListReviews(ctx, admin.ID, signin.ViewToReview, "", 0, [16]byte{})
	if err != nil || len(list) != 1 || !list[0].MayDecide {
		t.Fatalf("to review: %+v %v", list, err)
	}
	if _, err := rules.DecideReview(ctx, *p.Session.SignInReview, f.alice, true, ""); !errors.Is(err, signin.ErrNotReviewer) {
		t.Fatalf("self approval: %v", err)
	}
	if _, err := rules.DecideReview(ctx, *p.Session.SignInReview, admin, false, ""); !errors.Is(err, signin.ErrInvalid) {
		t.Fatalf("denial without comment: %v", err)
	}
	if _, err := rules.DecideReview(ctx, *p.Session.SignInReview, admin, true, ""); err != nil {
		t.Fatal(err)
	}
	if p, err = f.svc.Authenticate(ctx, cookie); err != nil || p.MFA != MFAComplete {
		t.Fatalf("approved: %+v %v", p, err)
	}
	if _, err := rules.DecideReview(ctx, *p.Session.SignInReview, admin, false, "no"); !errors.Is(err, signin.ErrDecided) {
		t.Fatalf("decided twice: %v", err)
	}

	// Denied: the session stays held, the user learns why.
	cookie, p, err = f.svc.Login(ctx, "alice", alicePassword, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rules.DecideReview(ctx, *p.Session.SignInReview, admin, false, "not expected today"); err != nil {
		t.Fatal(err)
	}
	if p, err = f.svc.Authenticate(ctx, cookie); err != nil || p.MFA != MFAApproval || p.Session.ReviewStatus() != signin.ReviewDenied {
		t.Fatalf("denied: %+v %v", p, err)
	}

	// Unanswered: it expires.
	cookie, p, err = f.svc.Login(ctx, "alice", alicePassword, client)
	if err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(6 * time.Minute)
	if p, err = f.svc.Authenticate(ctx, cookie); err != nil || p.MFA != MFAApproval || p.Session.ReviewStatus() != signin.ReviewExpired {
		t.Fatalf("expired: %+v %v", p, err)
	}
	if n, err := rules.ExpireDue(ctx); err != nil || n != 1 {
		t.Fatalf("expire due: %d %v", n, err)
	}

	// Ignored rules allow every sign-in.
	rules.Off = true
	if _, p, err := f.svc.Login(ctx, "alice", alicePassword, client); err != nil || p.MFA != MFAComplete {
		t.Fatalf("rules off: %+v %v", p, err)
	}
}
