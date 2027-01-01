// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package inventory

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/su2626/bastionos/services/controlplane/internal/iam"
	"github.com/su2626/bastionos/services/controlplane/internal/store/storetest"
)

func ptr[T any](v T) *T { return &v }

func TestNormalizeAddress(t *testing.T) {
	good := map[string]string{
		"10.0.0.1": "10.0.0.1", "2001:DB8::1": "2001:db8::1", "Web-01.Example.COM.": "web-01.example.com",
		" db ": "db", "host1": "host1",
		// Private ranges are what a bastion reaches (ADR-0119).
		"10.255.0.9": "10.255.0.9", "172.16.4.1": "172.16.4.1", "192.168.1.20": "192.168.1.20", "fd00::5": "fd00::5",
		"100.64.1.1": "100.64.1.1", "localhost.example.com": "localhost.example.com", "openbao": "openbao",
	}
	for in, want := range good {
		if got, ok := normalizeAddress(in); !ok || got != want {
			t.Errorf("normalizeAddress(%q) = %q %v, want %q", in, got, ok, want)
		}
	}
	// Never targets (ADR-0119): loopback, unspecified, link-local,
	// multicast, their IPv4-mapped forms, localhost.
	for _, bad := range []string{"127.0.0.1", "127.1.2.3", "::1", "0.0.0.0", "::", "169.254.169.254", "169.254.1.1", "fe80::1",
		"224.0.0.1", "ff02::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0", "0:0:0:0:0:0:0:1",
		"localhost", "LocalHost.", "db.localhost"} {
		if got, ok := normalizeAddress(bad); ok {
			t.Errorf("normalizeAddress(%q) accepted as %q", bad, got)
		}
	}
	for _, bad := range []string{"", "ssh://host", "host:22", "host/path", "-host", "a..b", "fe80::1%eth0", "1.2.3", "under_score", "host name"} {
		if got, ok := normalizeAddress(bad); ok {
			t.Errorf("normalizeAddress(%q) accepted as %q", bad, got)
		}
	}
}

func TestPlatformProtocols(t *testing.T) {
	linux, _ := PlatformByID("linux")
	if ps, ok := linux.protocols(nil); !ok || len(ps) != 1 || ps[0] != (Protocol{"ssh", 22}) {
		t.Errorf("defaults %v %v", ps, ok)
	}
	for _, bad := range [][]Protocol{{{"rdp", 3389}}, {{"ssh", 0}}, {{"ssh", 22}, {"ssh", 2222}}} {
		if _, ok := linux.protocols(bad); ok {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, ok := PlatformByID("plan9"); ok {
		t.Error("unknown platform")
	}
}

func TestInventory(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	ids := iam.New(db)
	acme, err := ids.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	beta, err := ids.CreateOrganization(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)

	// Nodes: a tree, unique sibling names, no cycles, delete when empty.
	prod, err := s.CreateNode(ctx, acme.ID, uuid.Nil, "Production")
	if err != nil {
		t.Fatal(err)
	}
	web, err := s.CreateNode(ctx, acme.ID, prod.ID, "Web")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateNode(ctx, acme.ID, uuid.Nil, "production"); !errors.Is(err, iam.ErrConflict) {
		t.Errorf("duplicate sibling: %v", err)
	}
	sub, err := s.CreateNode(ctx, acme.ID, web.ID, "Production")
	if err != nil {
		t.Errorf("same name elsewhere: %v", err)
	}
	if _, err := s.CreateNode(ctx, acme.ID, uuid.Nil, "a/b"); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("slash: %v", err)
	}
	if _, err := s.CreateNode(ctx, beta.ID, prod.ID, "Stolen"); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("parent of another organization: %v", err)
	}
	if _, err := s.UpdateNode(ctx, acme.ID, prod.ID, NodeUpdate{Parent: &web.ID}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("cycle: %v", err)
	}
	if _, err := s.UpdateNode(ctx, acme.ID, prod.ID, NodeUpdate{Parent: &prod.ID}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("own parent: %v", err)
	}
	moved, err := s.UpdateNode(ctx, acme.ID, web.ID, NodeUpdate{Parent: ptr(uuid.Nil), Name: ptr("Web servers")})
	if err != nil || moved.ParentID != uuid.Nil || moved.Name != "Web servers" {
		t.Errorf("move to top: %+v %v", moved, err)
	}

	// Assets.
	a, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "web-01", Address: "Web-01.Example.com", Platform: "linux", NodeID: web.ID})
	if err != nil {
		t.Fatal(err)
	}
	if a.Address != "web-01.example.com" || len(a.Protocols) != 1 || a.Protocols[0].Port != 22 || a.NodeID != web.ID {
		t.Errorf("created %+v", a)
	}
	if _, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "WEB-01", Address: "10.0.0.2", Platform: "linux"}); !errors.Is(err, iam.ErrConflict) {
		t.Errorf("duplicate name: %v", err)
	}
	if _, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "x", Address: "10.0.0.2", Platform: "linux", Protocols: []Protocol{{"rdp", 3389}}}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("protocol not accepted: %v", err)
	}
	if _, err := s.CreateAsset(ctx, beta.ID, AssetCreate{Name: "x", Address: "10.0.0.2", Platform: "linux", NodeID: web.ID}); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("node of another organization: %v", err)
	}
	win, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "dc-01", Address: "10.0.0.10", Platform: "windows",
		Protocols: []Protocol{{"rdp", 3389}, {"ssh", 2222}}})
	if err != nil || len(win.Protocols) != 2 {
		t.Fatalf("windows %+v %v", win, err)
	}
	// Changing the platform must keep protocols it accepts.
	if _, err := s.UpdateAsset(ctx, acme.ID, win.ID, AssetUpdate{Platform: ptr("linux")}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("platform change with rdp: %v", err)
	}
	up, err := s.UpdateAsset(ctx, acme.ID, win.ID, AssetUpdate{Platform: ptr("linux"), Protocols: &[]Protocol{{"ssh", 22}}, Status: ptr("disabled")})
	if err != nil || up.Platform != "linux" || len(up.Protocols) != 1 || up.Status != "disabled" {
		t.Errorf("update %+v %v", up, err)
	}
	list, _, err := s.ListAssets(ctx, acme.ID, AssetFilter{Search: "EXAMPLE"}, iam.Page{})
	if err != nil || len(list) != 1 || list[0].ID != a.ID {
		t.Errorf("search %v %v", list, err)
	}
	list, _, err = s.ListAssets(ctx, acme.ID, AssetFilter{Node: web.ID}, iam.Page{})
	if err != nil || len(list) != 1 {
		t.Errorf("by node %v %v", list, err)
	}
	// A node covers its sub-nodes.
	inSub, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: "web-sub", Address: "10.0.0.3", Platform: "linux", NodeID: sub.ID})
	if err != nil {
		t.Fatal(err)
	}
	if list, _, err := s.ListAssets(ctx, acme.ID, AssetFilter{Node: web.ID}, iam.Page{}); err != nil || len(list) != 2 {
		t.Errorf("by parent node %v %v", list, err)
	}
	if list, _, err := s.ListAssets(ctx, acme.ID, AssetFilter{Node: sub.ID}, iam.Page{}); err != nil || len(list) != 1 || list[0].ID != inSub.ID {
		t.Errorf("by sub-node %v %v", list, err)
	}
	// Without a node: only what is filed nowhere.
	if list, _, err := s.ListAssets(ctx, acme.ID, AssetFilter{Unfiled: true}, iam.Page{}); err != nil || len(list) != 1 || list[0].ID != win.ID {
		t.Errorf("in no node %v %v", list, err)
	}
	// Each node counts its own assets, not those below it.
	counted, _, err := s.ListNodes(ctx, acme.ID, iam.Page{})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range counted {
		if (n.ID == web.ID || n.ID == sub.ID) && n.Assets != 1 {
			t.Errorf("node %s counts %d assets, want 1", n.Name, n.Assets)
		}
	}
	if err := deleteAsset(t, db, s, ctx, nil, acme.ID, inSub.ID, false); err != nil {
		t.Fatal(err)
	}
	if list, _, _ := s.ListAssets(ctx, beta.ID, AssetFilter{}, iam.Page{}); len(list) != 0 {
		t.Errorf("beta sees %v", list)
	}
	if _, err := s.GetAsset(ctx, beta.ID, a.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("cross-organization read: %v", err)
	}

	// A node with an asset cannot be deleted.
	if err := s.DeleteNode(ctx, acme.ID, web.ID); !errors.Is(err, ErrNotEmpty) {
		t.Errorf("delete non-empty: %v", err)
	}
	if _, err := s.UpdateAsset(ctx, acme.ID, a.ID, AssetUpdate{Node: ptr(uuid.Nil)}); err != nil {
		t.Fatal(err)
	}
	children, _, _ := s.ListNodes(ctx, acme.ID, iam.Page{})
	for _, n := range children {
		if n.ParentID == web.ID {
			if err := s.DeleteNode(ctx, acme.ID, n.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.DeleteNode(ctx, acme.ID, web.ID); err != nil {
		t.Errorf("delete empty: %v", err)
	}
	if err := s.DeleteNode(ctx, acme.ID, web.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}

	// Accounts.
	root, err := s.CreateAccount(ctx, acme.ID, a.ID, AccountCreate{Username: "root", CredentialType: CredentialSSHKey, Privileged: true})
	if err != nil || root.HasSecret || !root.Privileged {
		t.Fatalf("account %+v %v", root, err)
	}
	if _, err := s.CreateAccount(ctx, acme.ID, a.ID, AccountCreate{Username: "root", CredentialType: CredentialPassword}); !errors.Is(err, iam.ErrConflict) {
		t.Errorf("duplicate username: %v", err)
	}
	if _, err := s.CreateAccount(ctx, acme.ID, a.ID, AccountCreate{Username: "Root", CredentialType: CredentialPassword}); err != nil {
		t.Errorf("usernames compare exactly: %v", err)
	}
	if _, err := s.CreateAccount(ctx, acme.ID, a.ID, AccountCreate{Username: "two words", CredentialType: CredentialPassword}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("space: %v", err)
	}
	if _, err := s.CreateAccount(ctx, beta.ID, a.ID, AccountCreate{Username: "x", CredentialType: CredentialPassword}); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("asset of another organization: %v", err)
	}
	if _, _, err := s.ListAccounts(ctx, beta.ID, a.ID, iam.Page{}); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("list on another organization's asset: %v", err)
	}
	accts, _, err := s.ListAccounts(ctx, acme.ID, a.ID, iam.Page{Limit: 1})
	if err != nil || len(accts) != 1 {
		t.Errorf("accounts %v %v", accts, err)
	}
	got, err := s.UpdateAccount(ctx, acme.ID, root.ID, AccountUpdate{Status: ptr("disabled"), Description: ptr(" break glass ")})
	if err != nil || got.Status != "disabled" || got.Description != "break glass" {
		t.Errorf("update account %+v %v", got, err)
	}
}

// TestConcurrentAssetUpdates races a platform change against unrelated
// changes: the asset must never end with protocols its platform refuses.
func TestConcurrentAssetUpdates(t *testing.T) {
	db := storetest.Migrated(t)
	ctx := t.Context()
	acme, err := iam.New(db).CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db)
	for i := range 20 {
		a, err := s.CreateAsset(ctx, acme.ID, AssetCreate{Name: fmt.Sprintf("host-%d", i), Address: "10.0.0.1", Platform: "linux"})
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := s.UpdateAsset(ctx, acme.ID, a.ID, AssetUpdate{Platform: ptr("windows"), Protocols: &[]Protocol{{"rdp", 3389}}}); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := s.UpdateAsset(ctx, acme.ID, a.ID, AssetUpdate{Description: ptr("front")}); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()
		got, err := s.GetAsset(ctx, acme.ID, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Platform != "windows" || got.Description != "front" {
			t.Fatalf("lost update: %+v", got)
		}
	}
}
