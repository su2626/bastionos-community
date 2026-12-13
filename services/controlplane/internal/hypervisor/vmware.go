// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package hypervisor

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// VMware vSphere: the VMs of a vCenter or of a standalone ESXi host,
// through the SOAP API (/sdk) both serve, with a user and its password (a
// read-only role is enough). The session is closed at the end. The
// address and the family are those VMware Tools report while the VM runs;
// templates are left out.

// vimVersion is the API version asked: vSphere 6.5 and later answer it.
const vimVersion = "urn:vim25/6.5"

type moRef struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}

type serviceContent struct {
	RootFolder        moRef `xml:"rootFolder"`
	PropertyCollector moRef `xml:"propertyCollector"`
	ViewManager       moRef `xml:"viewManager"`
	SessionManager    moRef `xml:"sessionManager"`
	About             struct {
		APIType      string `xml:"apiType"`
		InstanceUUID string `xml:"instanceUuid"`
	} `xml:"about"`
}

type objectContent struct {
	Obj     moRef `xml:"obj"`
	PropSet []struct {
		Name string `xml:"name"`
		Val  string `xml:"val"`
	} `xml:"propSet"`
}

type retrieveResult struct {
	Token   string          `xml:"token"`
	Objects []objectContent `xml:"objects"`
}

// soapFault is what vSphere answers to a refused call.
type soapFault struct {
	Code   string `xml:"faultcode"`
	String string `xml:"faultstring"`
	Detail struct {
		Inner []byte `xml:",innerxml"`
	} `xml:"detail"`
}

var errFault = errors.New("SOAP fault")

// soap calls method with body (the method's element, already written) and
// decodes the returnval of the answer into out.
func (c *client) soap(ctx context.Context, body string, out any) error {
	env := `<?xml version="1.0" encoding="UTF-8"?>` +
		`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="urn:vim25">` +
		`<soapenv:Body>` + body + `</soapenv:Body></soapenv:Envelope>`
	h := http.Header{}
	h.Set("Content-Type", "text/xml; charset=utf-8")
	h.Set("SOAPAction", vimVersion)
	status, b, err := c.do(ctx, http.MethodPost, "/sdk", h, strings.NewReader(env), http.StatusInternalServerError)
	if err != nil {
		return err
	}
	var res struct {
		Body struct {
			Fault  *soapFault `xml:"Fault"`
			Return struct {
				Inner []byte `xml:",innerxml"`
			} `xml:",any"`
		} `xml:"Body"`
	}
	if err := xml.Unmarshal(b, &res); err != nil {
		return fail(CodeBadResponse, errors.New("not the SOAP answer expected"))
	}
	if f := res.Body.Fault; f != nil || status != http.StatusOK {
		if f != nil && (bytes.Contains(f.Detail.Inner, []byte("InvalidLogin")) || bytes.Contains(f.Detail.Inner, []byte("NoPermission")) ||
			bytes.Contains(f.Detail.Inner, []byte("NotAuthenticated"))) {
			return fail(CodeUnauthorized, errFault)
		}
		return fail(CodeBadResponse, errFault)
	}
	if out == nil {
		return nil
	}
	if err := xml.Unmarshal(append(append([]byte("<r>"), res.Body.Return.Inner...), "</r>"...), out); err != nil {
		return fail(CodeBadResponse, errors.New("not the SOAP answer expected"))
	}
	return nil
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func this(m moRef) string {
	return `<_this type="` + esc(m.Type) + `">` + esc(m.Value) + `</_this>`
}

// vmProperties are the properties read of each VM.
var vmProperties = []string{"name", "config.template", "config.instanceUuid", "config.uuid", "config.guestFullName",
	"guest.guestFamily", "guest.guestFullName", "guest.ipAddress", "runtime.powerState"}

func listVMware(ctx context.Context, c *client, cfg Config) ([]Machine, error) {
	var sc struct {
		Content serviceContent `xml:"returnval"`
	}
	if err := c.soap(ctx, `<RetrieveServiceContent><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>`, &sc); err != nil {
		return nil, err
	}
	content := sc.Content
	if content.SessionManager.Value == "" || content.PropertyCollector.Value == "" || content.ViewManager.Value == "" || content.RootFolder.Value == "" {
		return nil, fail(CodeBadResponse, errors.New("no service content"))
	}
	if err := c.soap(ctx, `<Login>`+this(content.SessionManager)+`<userName>`+esc(cfg.Username)+`</userName><password>`+
		esc(cfg.Secret)+`</password></Login>`, nil); err != nil {
		var he *Error
		if errors.As(err, &he) && he.Code == CodeBadResponse && errors.Is(err, errFault) {
			// A refused login is a fault whatever its detail.
			return nil, fail(CodeUnauthorized, err)
		}
		return nil, err
	}
	defer func() {
		// Closing the session is best effort, with its own deadline.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = c.soap(cctx, `<Logout>`+this(content.SessionManager)+`</Logout>`, nil)
	}()
	var view struct {
		Ref moRef `xml:"returnval"`
	}
	if err := c.soap(ctx, `<CreateContainerView>`+this(content.ViewManager)+`<container type="`+esc(content.RootFolder.Type)+`">`+
		esc(content.RootFolder.Value)+`</container><type>VirtualMachine</type><recursive>true</recursive></CreateContainerView>`, &view); err != nil {
		return nil, err
	}
	var paths strings.Builder
	for _, p := range vmProperties {
		paths.WriteString("<pathSet>" + p + "</pathSet>")
	}
	spec := `<specSet><propSet><type>VirtualMachine</type>` + paths.String() + `</propSet>` +
		`<objectSet><obj type="ContainerView">` + esc(view.Ref.Value) + `</obj><skip>true</skip>` +
		`<selectSet xsi:type="TraversalSpec"><name>view</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet>` +
		`</objectSet></specSet>`
	var objects []objectContent
	var page struct {
		Result retrieveResult `xml:"returnval"`
	}
	err := c.soap(ctx, `<RetrievePropertiesEx>`+this(content.PropertyCollector)+spec+`<options><maxObjects>500</maxObjects></options></RetrievePropertiesEx>`, &page)
	for err == nil {
		objects = append(objects, page.Result.Objects...)
		if len(objects) > MaxMachines {
			err = fail(CodeTooMany, nil)
			break
		}
		if page.Result.Token == "" {
			break
		}
		token := page.Result.Token
		page.Result = retrieveResult{}
		err = c.soap(ctx, `<ContinueRetrievePropertiesEx>`+this(content.PropertyCollector)+`<token>`+esc(token)+`</token></ContinueRetrievePropertiesEx>`, &page)
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	_ = c.soap(cctx, `<DestroyView>`+this(view.Ref)+`</DestroyView>`, nil)
	cancel()
	if err != nil {
		return nil, err
	}
	instance := strings.TrimSpace(content.About.InstanceUUID)
	if instance == "" || strings.ContainsAny(instance, "/ ") {
		instance = "host/" + Host(cfg.URL)
	}
	out := make([]Machine, 0, len(objects))
	for _, o := range objects {
		p := map[string]string{}
		for _, ps := range o.PropSet {
			p[ps.Name] = strings.TrimSpace(ps.Val)
		}
		if p["config.template"] == "true" || o.Obj.Value == "" {
			continue
		}
		id := p["config.instanceUuid"]
		if id == "" {
			id = p["config.uuid"]
		}
		if id == "" {
			id = o.Obj.Value
		}
		name := cleanName(p["name"])
		if name == "" {
			name = o.Obj.Value
		}
		m := Machine{Key: "vmware/" + instance + "/" + id, Name: name, Type: "vm", Power: p["runtime.powerState"],
			Platform:    platformOf(p["guest.guestFamily"], p["guest.guestFullName"], p["config.guestFullName"]),
			Description: fmt.Sprintf("VMware VM %s", o.Obj.Value)}
		if a := hostAddress(p["guest.ipAddress"]); a != "" && usable(a) {
			m.Address = a
		}
		out = append(out, m)
	}
	return out, nil
}
