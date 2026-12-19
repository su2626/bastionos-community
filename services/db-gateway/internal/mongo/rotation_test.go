// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package mongo

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/su2626/bastionos/services/db-gateway/internal/dbcore"
)

// TestRotationAgainstMongoDB changes a user's own password with updateUser
// on a real server (FerretDB in CI, ADR-0139).
func TestRotationAgainstMongoDB(t *testing.T) {
	addr := os.Getenv("BASTION_TEST_MONGODB_ADDR")
	if addr == "" {
		t.Skip("BASTION_TEST_MONGODB_ADDR not set")
	}
	ctx := t.Context()
	uri := fmt.Sprintf("mongodb://%s:%s@%s/?authSource=admin", os.Getenv("BASTION_TEST_MONGODB_USER"), os.Getenv("BASTION_TEST_MONGODB_PASSWORD"), addr)
	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Disconnect(context.Background()) }()
	user := fmt.Sprintf("rot%d", time.Now().UnixNano()%1_000_000_000)
	const current, next = "first-Pass.1234567", "N3w:pass_word-890123AB"
	adminDB := client.Database("admin")
	// MongoDB lets a user change its own password with changeOwnPassword
	// only; FerretDB has no such role, nor needs it.
	roles := bson.A{bson.D{{Key: "role", Value: "readWrite"}, {Key: "db", Value: "admin"}}}
	role := user + "_own"
	if adminDB.RunCommand(ctx, bson.D{{Key: "createRole", Value: role}, {Key: "privileges", Value: bson.A{bson.D{
		{Key: "resource", Value: bson.D{{Key: "db", Value: "admin"}, {Key: "collection", Value: ""}}},
		{Key: "actions", Value: bson.A{"changeOwnPassword"}}}}}, {Key: "roles", Value: bson.A{}}}).Err() == nil {
		roles = append(roles, role)
		t.Cleanup(func() { _ = adminDB.RunCommand(context.Background(), bson.D{{Key: "dropRole", Value: role}}).Err() })
	}
	if err := adminDB.RunCommand(ctx, bson.D{{Key: "createUser", Value: user}, {Key: "pwd", Value: current},
		{Key: "roles", Value: roles}}).Err(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adminDB.RunCommand(context.Background(), bson.D{{Key: "dropUser", Value: user}}).Err() })
	host, port, _ := net.SplitHostPort(addr)
	p, _ := strconv.Atoi(port)
	g := dbcore.Grant{OrgID: "org", AssetName: "mongo", Address: host, Port: p, Username: user, CredentialType: "password"}
	eng := (&Server{Log: slog.New(slog.DiscardHandler)}).Rotation()

	// Without verified TLS, nothing is sent.
	if err := eng.Change(ctx, g, current, next); !errors.Is(err, dbcore.ErrRotationNeedsVerifiedTLS) {
		t.Fatalf("unverified link: %v", err)
	}
	rotateUnverified = true
	t.Cleanup(func() { rotateUnverified = false })
	if err := eng.Change(ctx, g, "wrong", next); !errors.Is(err, dbcore.ErrRotationSignIn) {
		t.Fatalf("wrong current password: %v", err)
	}
	if err := eng.Change(ctx, g, current, next); err != nil {
		t.Fatal(err)
	}
	if err := eng.SignIn(ctx, g, next); err != nil {
		t.Fatalf("new password: %v", err)
	}
	if err := eng.SignIn(ctx, g, current); !errors.Is(err, dbcore.ErrRotationSignIn) {
		t.Fatalf("old password: %v", err)
	}
}
