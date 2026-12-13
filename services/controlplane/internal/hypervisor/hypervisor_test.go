// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package hypervisor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/su2626/bastionos/libs/go/platform/targetguard"
)

// loopback lets the reader reach the test servers.
func loopback() *Reader { return &Reader{Dial: (&net.Dialer{}).DialContext} }

func code(err error) string {
	var he *Error
	if errors.As(err, &he) {
		return he.Code
	}
	return ""
}

func pinOf(srv *httptest.Server) string {
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func caOf(srv *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

// fakeProxmox serves a cluster of two nodes: a VM with a static address,
// a VM whose guest agent reports one, a container, a template and a
// stopped VM without address.
func fakeProxmox(t *testing.T, token string) *httptest.Server {
	t.Helper()
	data := map[string]any{
		"/api2/json/cluster/resources": []map[string]any{
			{"vmid": 100, "name": "web-1", "node": "pve1", "status": "running", "type": "qemu"},
			{"vmid": 101, "name": "win-ad", "node": "pve1", "status": "running", "type": "qemu"},
			{"vmid": 200, "name": "dns", "node": "pve2", "status": "running", "type": "lxc"},
			{"vmid": 900, "name": "tpl-debian", "node": "pve1", "status": "stopped", "type": "qemu", "template": 1},
			{"vmid": 102, "name": "", "node": "pve2", "status": "stopped", "type": "qemu"},
			{"id": "storage/pve1/local", "type": "storage", "node": "pve1"},
		},
		"/api2/json/cluster/status":             []map[string]any{{"type": "cluster", "name": "lab"}, {"type": "node", "name": "pve1"}},
		"/api2/json/nodes/pve1/qemu/100/config": map[string]any{"ostype": "l26", "ipconfig0": "ip=10.0.0.10/24,gw=10.0.0.1"},
		"/api2/json/nodes/pve1/qemu/101/config": map[string]any{"ostype": "win11", "agent": "1"},
		"/api2/json/nodes/pve1/qemu/101/agent/network-get-interfaces": map[string]any{"result": []map[string]any{
			{"name": "lo", "ip-addresses": []map[string]any{{"ip-address": "127.0.0.1", "ip-address-type": "ipv4"}}},
			{"name": "eth0", "ip-addresses": []map[string]any{
				{"ip-address": "fe80::1", "ip-address-type": "ipv6"},
				{"ip-address": "10.0.0.11", "ip-address-type": "ipv4"}}}}},
		"/api2/json/nodes/pve2/lxc/200/config":     map[string]any{"ostype": "alpine", "net0": "name=eth0,bridge=vmbr0,ip=dhcp"},
		"/api2/json/nodes/pve2/lxc/200/interfaces": []map[string]any{{"name": "lo", "inet": "127.0.0.1/8"}, {"name": "eth0", "inet": "10.0.0.53/24"}},
		"/api2/json/nodes/pve2/qemu/102/config":    map[string]any{"ostype": "other"},
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "PVEAPIToken="+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		d, ok := data[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": d})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestProxmox(t *testing.T) {
	srv := fakeProxmox(t, "root@pam!bastion=s3cret")
	cfg := Config{Kind: Proxmox, URL: srv.URL, Username: "root@pam!bastion", Secret: "s3cret", CAPEM: caOf(srv)}
	ms, err := loopback().List(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Machine{
		"proxmox/cluster/lab/qemu/100": {Name: "web-1", Address: "10.0.0.10", Platform: "linux", Type: "vm", Host: "pve1", Power: "running"},
		"proxmox/cluster/lab/qemu/101": {Name: "win-ad", Address: "10.0.0.11", Platform: "windows", Type: "vm", Host: "pve1", Power: "running"},
		"proxmox/cluster/lab/lxc/200":  {Name: "dns", Address: "10.0.0.53", Platform: "linux", Type: "container", Host: "pve2", Power: "running"},
		"proxmox/cluster/lab/qemu/102": {Name: "qemu-102", Address: "", Platform: "linux", Type: "vm", Host: "pve2", Power: "stopped"},
	}
	if len(ms) != len(want) {
		t.Fatalf("machines = %+v", ms)
	}
	for _, m := range ms {
		w, ok := want[m.Key]
		m.Key, m.Description = "", ""
		if !ok || m != w {
			t.Errorf("machine %+v, want %+v", m, w)
		}
	}

	// A wrong secret, a password instead of a token.
	cfg.Secret = "wrong"
	if _, err := loopback().List(context.Background(), cfg); code(err) != CodeUnauthorized {
		t.Errorf("wrong secret: %v", err)
	}
	cfg.Username = "root@pam"
	if _, err := loopback().List(context.Background(), cfg); code(err) != CodeInvalid {
		t.Errorf("password: %v", err)
	}
}

func TestProxmoxSingleNode(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api2/json/cluster/resources":
			_, _ = io.WriteString(w, `{"data":[{"vmid":105,"name":"nas","node":"pve","status":"running","type":"lxc"}]}`)
		case "/api2/json/cluster/status":
			_, _ = io.WriteString(w, `{"data":[{"type":"node","name":"pve"}]}`)
		case "/api2/json/nodes/pve/lxc/105/config":
			_, _ = io.WriteString(w, `{"data":{"ostype":"debian","net0":"name=eth0,ip=192.168.1.20/24,ip6=fd00::20/64"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	ms, err := loopback().List(context.Background(), Config{Kind: Proxmox, URL: srv.URL + "/", Username: "a@pve!b", Secret: "c", Fingerprint: pinOf(srv)})
	if err != nil || len(ms) != 1 || ms[0].Key != "proxmox/node/pve/lxc/105" || ms[0].Address != "192.168.1.20" {
		t.Fatalf("%+v %v", ms, err)
	}
}

// fakeVSphere answers the SOAP calls the reader makes, as vCenter does:
// three VMs (one a template), in pages of two.
func fakeVSphere(t *testing.T, user, password string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var logouts atomic.Int32
	vm := func(moref, name, uuid, family, ip, power, template string) string {
		s := `<objects><obj type="VirtualMachine">` + moref + `</obj>` +
			`<propSet><name>name</name><val xsi:type="xsd:string">` + name + `</val></propSet>` +
			`<propSet><name>config.instanceUuid</name><val xsi:type="xsd:string">` + uuid + `</val></propSet>` +
			`<propSet><name>config.template</name><val xsi:type="xsd:boolean">` + template + `</val></propSet>` +
			`<propSet><name>runtime.powerState</name><val xsi:type="VirtualMachinePowerState">` + power + `</val></propSet>`
		if family != "" {
			s += `<propSet><name>guest.guestFamily</name><val xsi:type="xsd:string">` + family + `</val></propSet>`
		}
		if ip != "" {
			s += `<propSet><name>guest.ipAddress</name><val xsi:type="xsd:string">` + ip + `</val></propSet>`
		}
		return s + `</objects>`
	}
	respond := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" `+
			`xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>`+body+`</soapenv:Body></soapenv:Envelope>`)
	}
	logged := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s := string(b)
		if r.URL.Path != "/sdk" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch {
		case strings.Contains(s, "<RetrieveServiceContent>"):
			respond(w, 200, `<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><rootFolder type="Folder">group-d1</rootFolder>`+
				`<propertyCollector type="PropertyCollector">propertyCollector</propertyCollector><viewManager type="ViewManager">ViewManager</viewManager>`+
				`<about><apiType>VirtualCenter</apiType><instanceUuid>vc-1</instanceUuid></about><sessionManager type="SessionManager">SessionManager</sessionManager>`+
				`</returnval></RetrieveServiceContentResponse>`)
		case strings.Contains(s, "<Login>"):
			if !strings.Contains(s, "<userName>"+esc(user)+"</userName><password>"+esc(password)+"</password>") {
				respond(w, 500, `<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>Login failure</faultstring>`+
					`<detail><InvalidLoginFault xmlns="urn:vim25" xsi:type="InvalidLogin"></InvalidLoginFault></detail></soapenv:Fault>`)
				return
			}
			logged = true
			http.SetCookie(w, &http.Cookie{Name: "vmware_soap_session", Value: "abc"})
			respond(w, 200, `<LoginResponse xmlns="urn:vim25"><returnval><key>abc</key></returnval></LoginResponse>`)
		case !logged || r.Header.Get("Cookie") != "vmware_soap_session=abc":
			respond(w, 500, `<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>not authenticated</faultstring>`+
				`<detail><NotAuthenticatedFault xmlns="urn:vim25" xsi:type="NotAuthenticated"></NotAuthenticatedFault></detail></soapenv:Fault>`)
		case strings.Contains(s, "<CreateContainerView>"):
			respond(w, 200, `<CreateContainerViewResponse xmlns="urn:vim25"><returnval type="ContainerView">session[1]view-1</returnval></CreateContainerViewResponse>`)
		case strings.Contains(s, "<RetrievePropertiesEx>"):
			respond(w, 200, `<RetrievePropertiesExResponse xmlns="urn:vim25"><returnval><token>t1</token>`+
				vm("vm-1", "db &amp; co", "u-1", "linuxGuest", "10.1.0.5", "poweredOn", "false")+
				vm("vm-2", "tpl", "u-2", "", "", "poweredOff", "true")+
				`</returnval></RetrievePropertiesExResponse>`)
		case strings.Contains(s, "<ContinueRetrievePropertiesEx>") && strings.Contains(s, "<token>t1</token>"):
			respond(w, 200, `<ContinueRetrievePropertiesExResponse xmlns="urn:vim25"><returnval>`+
				vm("vm-3", "dc01", "u-3", "windowsGuest", "fe80::5", "poweredOn", "false")+
				`</returnval></ContinueRetrievePropertiesExResponse>`)
		case strings.Contains(s, "<DestroyView>"):
			respond(w, 200, `<DestroyViewResponse xmlns="urn:vim25"></DestroyViewResponse>`)
		case strings.Contains(s, "<Logout>"):
			logouts.Add(1)
			respond(w, 200, `<LogoutResponse xmlns="urn:vim25"></LogoutResponse>`)
		default:
			respond(w, 500, `<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>unknown</faultstring></soapenv:Fault>`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &logouts
}

func TestVMware(t *testing.T) {
	srv, logouts := fakeVSphere(t, "ro@vsphere.local", "p<w>&d")
	cfg := Config{Kind: VMware, URL: srv.URL + "/sdk", Username: "ro@vsphere.local", Secret: "p<w>&d", CAPEM: caOf(srv)}
	ms, err := loopback().List(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 {
		t.Fatalf("machines = %+v", ms)
	}
	if m := ms[0]; m.Key != "vmware/vc-1/u-1" || m.Name != "db & co" || m.Address != "10.1.0.5" || m.Platform != "linux" || m.Power != "poweredOn" {
		t.Errorf("first = %+v", m)
	}
	// A link-local address is never a target.
	if m := ms[1]; m.Key != "vmware/vc-1/u-3" || m.Address != "" || m.Platform != "windows" {
		t.Errorf("second = %+v", m)
	}
	if logouts.Load() != 1 {
		t.Errorf("logouts = %d", logouts.Load())
	}
	cfg.Secret = "wrong"
	if _, err := loopback().List(context.Background(), cfg); code(err) != CodeUnauthorized {
		t.Errorf("wrong password: %v", err)
	}
}

func TestTLS(t *testing.T) {
	srv := fakeProxmox(t, "a@pam!b=c")
	cfg := Config{Kind: Proxmox, URL: srv.URL, Username: "a@pam!b", Secret: "c"}
	// Not trusted: the certificate is shown, to be accepted.
	_, err := loopback().List(context.Background(), cfg)
	var he *Error
	if !errors.As(err, &he) || he.Code != CodeTLS || he.Certificate == nil {
		t.Fatalf("untrusted: %v", err)
	}
	if f, _ := NormalizeFingerprint(he.Certificate.Fingerprint); f != pinOf(srv) || len(he.Certificate.Names) == 0 {
		t.Errorf("certificate = %+v", he.Certificate)
	}
	// Accepted: its fingerprint is pinned.
	cfg.Fingerprint = he.Certificate.Fingerprint
	if _, err := loopback().List(context.Background(), cfg); err != nil {
		t.Errorf("pinned: %v", err)
	}
	// Another certificate than the one accepted.
	cfg.Fingerprint = strings.Repeat("ab", 32)
	if _, err := loopback().List(context.Background(), cfg); code(err) != CodeTLS {
		t.Errorf("other pin: %v", err)
	}
}

func TestRefused(t *testing.T) {
	r := &Reader{}
	for _, u := range []string{"http://pve.example.com:8006", "https://u:p@pve.example.com", "https://pve.example.com/api2", "https://pve.example.com/?a=1", "ftp://x", ""} {
		if r.CheckURL(u) {
			t.Errorf("CheckURL(%q)", u)
		}
	}
	for _, u := range []string{"https://pve.example.com:8006", "https://vc.example.com/sdk", "https://10.0.0.5/"} {
		if !r.CheckURL(u) {
			t.Errorf("!CheckURL(%q)", u)
		}
	}
	// The guard refuses the loopback and the metadata service.
	g, err := targetguard.New(targetguard.Settings{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r = &Reader{Dial: g.DialContext}
	for _, u := range []string{"https://127.0.0.1:8006", "https://169.254.169.254", "https://localhost:8006"} {
		if _, err := r.List(context.Background(), Config{Kind: Proxmox, URL: u, Username: "a@pam!b", Secret: "c"}); code(err) != CodeForbidden {
			t.Errorf("%s: %v", u, err)
		}
	}
	if _, err := r.List(context.Background(), Config{Kind: "xen", URL: "https://x.example.com", Username: "a", Secret: "b"}); code(err) != CodeInvalid {
		t.Errorf("kind: %v", err)
	}
	if _, err := r.List(context.Background(), Config{Kind: VMware, URL: "https://x.example.com", Username: "a", Secret: "b", Fingerprint: "zz"}); code(err) != CodeInvalid {
		t.Errorf("fingerprint: %v", err)
	}
}

func TestPlatformOf(t *testing.T) {
	for in, want := range map[string]string{"l26": "linux", "win11": "windows", "windowsGuest": "windows", "freebsd64Guest": "unix",
		"other": "linux", "Microsoft Windows Server 2022 (64-bit)": "windows", "darwin22_64Guest": "macos", "VyOS": "network"} {
		if got := platformOf(in); got != want {
			t.Errorf("platformOf(%q) = %s, want %s", in, got, want)
		}
	}
}
