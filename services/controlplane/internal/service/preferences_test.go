// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"net/http"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/store"
)

func TestPreferencesEndpoints(t *testing.T) {
	a := newTestAPI(t)
	a.user(store.SystemOrgID, "root", authz.RoleOrgAdmin)
	a.user(store.SystemOrgID, "bob", "")
	root, bob := a.login("root"), a.login("bob")

	const defaults = `{"locale":"auto","terminal_suggestions":true,"terminal_theme":"bastion","ui_theme":"amber"}`
	rec := bob.do(http.MethodGet, "/api/v1/me/preferences", "")
	expect(t, rec, http.StatusOK, "")
	if strings.TrimSpace(rec.Body.String()) != defaults {
		t.Errorf("defaults %s", rec.Body)
	}
	rec = bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"ui_theme":"paper"}`)
	expect(t, rec, http.StatusOK, "")
	rec = bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"terminal_theme":"nord","locale":"fr"}`)
	expect(t, rec, http.StatusOK, "")
	if want := `{"locale":"fr","terminal_suggestions":true,"terminal_theme":"nord","ui_theme":"paper"}`; strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("after two changes %s", rec.Body)
	}
	rec = bob.do(http.MethodGet, "/api/v1/auth/session", "")
	expect(t, rec, http.StatusOK, "")
	if !strings.Contains(rec.Body.String(), `"preferences":{"locale":"fr","terminal_suggestions":true,"terminal_theme":"nord","ui_theme":"paper"}`) {
		t.Errorf("session %s", rec.Body)
	}
	// The suggestions of the web terminal turn off and on, alone.
	rec = bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"terminal_suggestions":false}`)
	expect(t, rec, http.StatusOK, "")
	if want := `{"locale":"fr","terminal_suggestions":false,"terminal_theme":"nord","ui_theme":"paper"}`; strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("suggestions off %s", rec.Body)
	}
	expect(t, bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"ui_theme":"slate"}`), http.StatusOK, "")
	rec = bob.do(http.MethodGet, "/api/v1/me/preferences", "")
	if !strings.Contains(rec.Body.String(), `"terminal_suggestions":false`) {
		t.Errorf("suggestions kept off %s", rec.Body)
	}
	expect(t, bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"terminal_suggestions":"no"}`), http.StatusBadRequest, "")
	expect(t, bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"terminal_suggestions":true}`), http.StatusOK, "")
	expect(t, bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"ui_theme":"paper"}`), http.StatusOK, "")
	expect(t, bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"ui_theme":"neon"}`), http.StatusBadRequest, "")
	// The classic layout's themes.
	for _, theme := range []string{"classic", "classic-dark", "paper"} {
		expect(t, bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"ui_theme":"`+theme+`"}`), http.StatusOK, "")
	}
	expect(t, bob.do(http.MethodPatch, "/api/v1/me/preferences", `{}`), http.StatusBadRequest, "")
	expect(t, bob.do(http.MethodPatch, "/api/v1/me/preferences", `{"user_id":"x"}`), http.StatusBadRequest, "")

	// Another user's preferences are untouched.
	rec = root.do(http.MethodGet, "/api/v1/me/preferences", "")
	if strings.TrimSpace(rec.Body.String()) != defaults {
		t.Errorf("root %s", rec.Body)
	}

	// The inventory summary counts what the organization holds.
	base := "/api/v1/orgs/" + store.SystemOrgID.String()
	expect(t, root.do(http.MethodPost, base+"/assets", `{"name":"web-01","address":"10.0.0.1","platform":"linux"}`), http.StatusCreated, "")
	rec = root.do(http.MethodPost, base+"/assets", `{"name":"web-02","address":"10.0.0.2","platform":"linux"}`)
	expect(t, rec, http.StatusCreated, "")
	web2 := decodeID(t, rec.Body.String())
	expect(t, root.do(http.MethodPost, base+"/assets/"+web2.String()+"/accounts", `{"username":"root","credential_type":"ssh_key","privileged":true}`), http.StatusCreated, "")
	rec = root.do(http.MethodGet, base+"/inventory/summary", "")
	expect(t, rec, http.StatusOK, "")
	want := `{"accounts_active":1,"accounts_privileged":1,"accounts_without_secret":1,"assets_active":2,"assets_disabled":0,"assets_without_account":1,"nodes":0}`
	if strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("summary %s", rec.Body)
	}
	expect(t, bob.do(http.MethodGet, base+"/inventory/summary", ""), http.StatusForbidden, "FORBIDDEN")
}
