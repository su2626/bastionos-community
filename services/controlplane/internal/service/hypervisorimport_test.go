// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package service

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/su2626/bastionos/services/controlplane/internal/api/apigen"
	"github.com/su2626/bastionos/services/controlplane/internal/authz"
	"github.com/su2626/bastionos/services/controlplane/internal/hypervisor"
)

// TestHypervisorImport covers the Community import of a hypervisor's
// machines (ADR-0121): who may read and import, the certificate accepted,
// what the preview tells, a second import that updates, refusals one by
// one, and the audit, which never holds the credential.
func TestHypervisorImport(t *testing.T) {
	a := newTestAPI(t)
	ctx := t.Context()
	acme, err := a.iam.CreateOrganization(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	a.user(acme.ID, "carol", authz.RoleOrgAdmin)
	a.user(acme.ID, "bob", authz.RoleOrgAuditor)
	carol, bob := a.login("carol"), a.login("bob")
	base := "/api/v1/orgs/" + acme.ID.String()
	a.srv.Hypervisors = &hypervisor.Reader{Dial: (&net.Dialer{}).DialContext}

	pve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken=bastion@pve!import=t0ken" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api2/json/cluster/resources":
			_, _ = io.WriteString(w, `{"data":[{"vmid":100,"name":"web-1","node":"pve1","status":"running","type":"qemu"},`+
				`{"vmid":200,"name":"dns","node":"pve1","status":"running","type":"lxc"},`+
				`{"vmid":300,"name":"Legacy","node":"pve1","status":"stopped","type":"qemu"}]}`)
		case "/api2/json/cluster/status":
			_, _ = io.WriteString(w, `{"data":[{"type":"cluster","name":"lab"}]}`)
		case "/api2/json/nodes/pve1/qemu/100/config":
			_, _ = io.WriteString(w, `{"data":{"ostype":"l26","ipconfig0":"ip=10.0.0.10/24"}}`)
		case "/api2/json/nodes/pve1/lxc/200/config":
			_, _ = io.WriteString(w, `{"data":{"ostype":"debian","net0":"name=eth0,ip=10.0.0.53/24"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer pve.Close()

	connection := func(secret, fingerprint string) string {
		b, _ := json.Marshal(map[string]string{"kind": "proxmox", "url": pve.URL, "username": "bastion@pve!import", "secret": secret, "fingerprint": fingerprint})
		return string(b)
	}
	// An auditor reads assets but does not import them.
	expect(t, bob.do(http.MethodPost, base+"/hypervisor-imports/preview", connection("t0ken", "")), http.StatusForbidden, "FORBIDDEN")
	expect(t, carol.do(http.MethodPost, base+"/hypervisor-imports/preview",
		`{"kind":"proxmox","url":"https://pve.example.com/api2","username":"a@pve!b","secret":"c"}`), http.StatusBadRequest, "")

	// A certificate not trusted is shown; once accepted, it is pinned.
	rec := carol.do(http.MethodPost, base+"/hypervisor-imports/preview", connection("t0ken", ""))
	expect(t, rec, http.StatusOK, "")
	pv := decode[apigen.HypervisorPreview](t, rec)
	if pv.Error == nil || pv.Error.Code != hypervisor.CodeTLS || pv.Error.Certificate == nil {
		t.Fatalf("untrusted: %s", rec.Body)
	}
	fingerprint := pv.Error.Certificate.Fingerprint
	rec = carol.do(http.MethodPost, base+"/hypervisor-imports/preview", connection("wrong", fingerprint))
	if pv = decode[apigen.HypervisorPreview](t, rec); pv.Error == nil || pv.Error.Code != hypervisor.CodeUnauthorized {
		t.Fatalf("wrong token: %s", rec.Body)
	}
	rec = carol.do(http.MethodPost, base+"/hypervisor-imports/preview", connection("t0ken", fingerprint))
	expect(t, rec, http.StatusOK, "")
	if pv = decode[apigen.HypervisorPreview](t, rec); pv.Error != nil || len(pv.Machines) != 3 || pv.Machines[0].Address != "10.0.0.10" ||
		pv.Machines[0].Key != "proxmox/cluster/lab/qemu/100" || pv.Machines[0].Asset != nil {
		t.Fatalf("preview: %s", rec.Body)
	}

	// An asset already named Legacy, by hand.
	expect(t, carol.do(http.MethodPost, base+"/assets", `{"name":"legacy","address":"10.0.0.99","platform":"linux"}`), http.StatusCreated, "")

	importBody := func(web string) string {
		return `{"kind":"proxmox","url":"` + pve.URL + `","tags":["homelab"],"machines":[` +
			`{"key":"proxmox/cluster/lab/qemu/100","name":"` + web + `","address":"10.0.0.10","platform":"linux"},` +
			`{"key":"proxmox/cluster/lab/lxc/200","name":"dns","address":"10.0.0.53","platform":"linux","description":"Proxmox container 200"},` +
			`{"key":"proxmox/cluster/lab/qemu/300","name":"Legacy","address":"10.0.0.30","platform":"linux"},` +
			`{"key":"proxmox/cluster/lab/qemu/301","name":"loop","address":"127.0.0.1","platform":"linux"}]}`
	}
	expect(t, bob.do(http.MethodPost, base+"/hypervisor-imports", importBody("web-1")), http.StatusForbidden, "FORBIDDEN")
	expect(t, carol.do(http.MethodPost, base+"/hypervisor-imports",
		`{"kind":"vmware","machines":[{"key":"proxmox/x/qemu/1","name":"x","address":"10.0.0.1","platform":"linux"}]}`), http.StatusBadRequest, "")
	rec = carol.do(http.MethodPost, base+"/hypervisor-imports", importBody("web-1"))
	expect(t, rec, http.StatusOK, "")
	res := decode[apigen.HypervisorImportResult](t, rec)
	outcomes := func(r apigen.HypervisorImportResult) string {
		var s []string
		for _, x := range r.Results {
			code := ""
			if x.Code != nil {
				code = *x.Code
			}
			s = append(s, string(x.Outcome)+":"+code)
		}
		return strings.Join(s, ",")
	}
	if got := outcomes(res); got != "created:,created:,failed:ASSET_NAME_TAKEN,failed:VALIDATION_FAILED" {
		t.Fatalf("import: %s", got)
	}
	web := *res.Results[0].AssetId
	rec = carol.do(http.MethodGet, base+"/assets/"+web.String(), "")
	if s := rec.Body.String(); !strings.Contains(s, `"homelab"`) || !strings.Contains(s, "Imported from 127.0.0.1") {
		t.Fatalf("asset: %s", s)
	}

	// The preview now tells what was imported and which name is taken.
	rec = carol.do(http.MethodPost, base+"/hypervisor-imports/preview", connection("t0ken", fingerprint))
	pv = decode[apigen.HypervisorPreview](t, rec)
	if pv.Machines[0].Asset == nil || pv.Machines[0].Asset.Id != web || pv.Machines[0].NameTaken != nil ||
		pv.Machines[2].NameTaken == nil || !*pv.Machines[2].NameTaken {
		t.Fatalf("preview again: %s", rec.Body)
	}

	// Imported again, the machine's asset is updated, not doubled.
	rec = carol.do(http.MethodPost, base+"/hypervisor-imports", importBody("web-1-renamed"))
	res = decode[apigen.HypervisorImportResult](t, rec)
	if res.Results[0].Outcome != apigen.HypervisorImportResultResultsOutcomeUpdated || *res.Results[0].AssetId != web {
		t.Fatalf("again: %s", rec.Body)
	}

	// The audit names the hypervisor and the module, never the token.
	rec = carol.do(http.MethodGet, base+"/audit-events?limit=100", "")
	s := rec.Body.String()
	if !strings.Contains(s, `"resource":"hypervisor_import"`) || !strings.Contains(s, `"module":"proxmox"`) ||
		!strings.Contains(s, `"code":"HYPERVISOR_TLS_FAILED"`) || strings.Contains(s, "t0ken") {
		t.Fatalf("audit: %s", s)
	}
}
