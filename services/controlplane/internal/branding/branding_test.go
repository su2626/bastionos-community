// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package branding

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func uri(mime string, b []byte) string {
	return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(b)
}

var png = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")

func TestNormalize(t *testing.T) {
	b := Branding{ProductName: "  Acme Bastion ", Accent: "#1F6FEB", LoginMessage: "Accès réservé.\r\nTout est enregistré.",
		BannerText: "PRODUCTION", BannerLevel: BannerCritical, Logo: uri("image/png", png),
		Favicon: uri("image/x-icon", []byte{0, 0, 1, 0, 1, 0})}
	if err := b.Normalize(); err != nil {
		t.Fatal(err)
	}
	if b.ProductName != "Acme Bastion" || b.Accent != "#1f6feb" || b.LoginMessage != "Accès réservé.\nTout est enregistré." {
		t.Errorf("normalized: %+v", b)
	}
	if !b.Customized() || (Branding{}).Customized() {
		t.Error("customized")
	}
	noLevel := Branding{BannerLevel: BannerInfo}
	if err := noLevel.Normalize(); err != nil || noLevel.BannerLevel != "" {
		t.Errorf("level without text: %v %q", err, noLevel.BannerLevel)
	}
}

func TestNormalizeRefuses(t *testing.T) {
	big := make([]byte, MaxLogoBytes+1)
	copy(big, png)
	cases := map[string]Branding{
		"product_name":  {ProductName: strings.Repeat("x", MaxProductName+1)},
		"product_name ": {ProductName: "Acme\u202eevil"},
		"banner_text":   {BannerText: "a\nb", BannerLevel: BannerInfo},
		"banner_level":  {BannerText: "PROD"},
		"accent":        {Accent: "red"},
		"logo":          {Logo: uri("image/png", big)},
		"logo ":         {Logo: uri("image/png", []byte("GIF89a"))},
		"logo  ":        {Logo: uri("image/gif", []byte("GIF89a"))},
		"logo   ":       {Logo: "https://example.com/logo.png"},
		"logo_dark":     {LogoDark: uri("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))},
		"logo_dark ":    {LogoDark: uri("image/svg+xml", []byte(`<svg onload="alert(1)"></svg>`))},
		"logo    ":      {Logo: uri("image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><animate/onbegin="alert(1)"/></svg>`))},
		"logo_dark  ":   {LogoDark: uri("image/svg+xml", []byte(`<svg><image href="https://tracker.example/x.png"/></svg>`))},
		"logo_dark   ":  {LogoDark: uri("image/svg+xml", []byte(`<svg><style>@import url(//x.example/a.css);</style></svg>`))},
		"favicon":       {Favicon: uri("image/x-icon", png)},
		"login_message": {LoginMessage: "a\x00b"},
	}
	for name, b := range cases {
		err := b.Normalize()
		var inv *InvalidError
		if !errors.As(err, &inv) || !errors.Is(err, ErrInvalid) || inv.Field != strings.TrimSpace(name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An ICO is a favicon only.
	ico := Branding{Logo: uri("image/x-icon", []byte{0, 0, 1, 0})}
	if err := ico.Normalize(); err == nil {
		t.Error("ICO logo accepted")
	}
}

func TestSafeSVG(t *testing.T) {
	ok := `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 10 10">
<defs><linearGradient id="g"/></defs><rect fill="url(#g)" width="10" height="10"/><a href="#g"/></svg>`
	if !safeSVG([]byte(ok)) {
		t.Error("plain SVG refused")
	}
	for _, bad := range []string{`<html></html>`, `<svg><foreignObject/></svg>`, `<svg><a href="javascript:x"/></svg>`, `<svg><use href="#a"/></svg>`, "\xff<svg>"} {
		if safeSVG([]byte(bad)) {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestSafeSVGAllowList covers what a text filter missed: entities and CSS
// escapes are decoded before the checks, and whatever is not on the list
// is refused.
func TestSafeSVGAllowList(t *testing.T) {
	const open = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">`
	for _, good := range []string{
		// The console's own favicon (web/public/favicon.svg).
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" fill="#0b0c0d"/><path fill="#e9a23b" d="M5 27V9h5v4h4V9h4v4h4V9h5v18H19v-7h-6v7z"/></svg>`,
		open + `<title>Acme</title><desc>Logo</desc><defs><radialGradient id="r"><stop offset="0" stop-color="#fff"/></radialGradient>` +
			`<linearGradient id="l" xlink:href="#r"/><clipPath id="c"><circle r="4"/></clipPath><mask id="m"><ellipse rx="1" ry="2"/></mask></defs>` +
			`<g clip-path="url(#c)" mask="url('#m')" style="fill: url(#l); stroke: rgb(0, 0, 0)"><line x2="1"/><polyline points="0,0 1,1"/><polygon points="0,0 1,1 1,0"/>` +
			`<text xml:space="preserve">Acme &amp; Co<tspan>.</tspan></text></g><image href="data:image/png;base64,iVBORw0KGgo="/></svg>`,
		"<!-- Generator: x -->\n" + open + "<path d=\"M0 0\"/></svg>\n",
	} {
		if !safeSVG([]byte(good)) {
			t.Errorf("refused %q", good)
		}
	}
	for name, bad := range map[string]string{
		"set-href-entity":   open + `<a><set attributeName="href" to="&#106;avascript:alert(document.domain)"/><rect width="100" height="100"/></a></svg>`,
		"animate-href":      open + `<a><animate attributeName="href" values="&#x6a;avascript:alert(1)"/><text y="20">x</text></a></svg>`,
		"css-import-escape": open + `<style>@\69mport "https://attacker.example/x.css";</style></svg>`,
		"css-url-escape":    open + `<style>svg{background:url(\68ttps://attacker.example/beacon)}</style></svg>`,
		"attr-url-escape":   open + `<rect style="fill:\75rl(\68ttps://attacker.example/b)"/></svg>`,
		"attr-url-remote":   open + `<rect fill="url(https://attacker.example/b#x)"/></svg>`,
		"attr-url-entity":   open + `<rect fill="url(&#104;ttps://attacker.example/b)"/></svg>`,
		"href-entity":       open + `<a href="&#106;avascript:alert(1)"><rect/></a></svg>`,
		"xlink-href-remote": open + `<a xlink:href="https://attacker.example/"><rect/></a></svg>`,
		"image-remote":      open + `<image href="https://attacker.example/x.png"/></svg>`,
		"image-svg-data":    open + `<image href="data:image/svg+xml;base64,PHN2Zz4="/></svg>`,
		"use":               open + `<use href="https://attacker.example/s.svg#a"/></svg>`,
		"script-ns":         open + `<h:script xmlns:h="http://www.w3.org/1999/xhtml">alert(1)</h:script></svg>`,
		"foreignObject":     open + `<foreignObject><div/></foreignObject></svg>`,
		"unknown":           open + `<filter id="f"/></svg>`,
		"event":             open + `<rect onclick="alert(1)"/></svg>`,
		"event-upper":       open + `<rect ONCLICK="alert(1)"/></svg>`,
		"xml-base":          open + `<a xml:base="javascript:" href="#a"><rect id="a"/></a></svg>`,
		"doctype":           `<!DOCTYPE svg [<!ENTITY x "javascript:">]>` + open + `</svg>`,
		"undefined-entity":  open + `<text>&x;</text></svg>`,
		"stylesheet-pi":     `<?xml-stylesheet href="https://attacker.example/a.css"?>` + open + `</svg>`,
		"two-roots":         open + `</svg><svg/>`,
		"not-svg-root":      `<g xmlns="http://www.w3.org/2000/svg"/>`,
		"xhtml-root":        `<svg xmlns="http://www.w3.org/1999/xhtml"/>`,
		"unclosed":          open + `<g>`,
		"trailing-text":     open + `</svg>junk`,
		"latin1":            `<?xml version="1.0" encoding="ISO-8859-1"?>` + open + `</svg>`,
	} {
		if safeSVG([]byte(bad)) {
			t.Errorf("%s: accepted %q", name, bad)
		}
	}
}

func TestChangeData(t *testing.T) {
	logo := uri("image/png", png)
	d := ChangeData(Branding{ProductName: "A"}, Branding{ProductName: "B", Logo: logo})
	if _, ok := d["accent"]; ok {
		t.Error("unchanged field recorded")
	}
	if d["product_name"].(map[string]any)["to"] != "B" {
		t.Errorf("product_name: %v", d)
	}
	to := d["logo"].(map[string]any)["to"].(string)
	if !strings.HasPrefix(to, "sha256:") || strings.Contains(to, "base64") {
		t.Errorf("logo digest: %q", to)
	}
}
