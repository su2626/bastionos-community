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
