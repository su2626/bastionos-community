// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package branding is the console in the customer's colours (ADR-0104), an
// Enterprise Basic function: the product name, the logos, the favicon, the
// accent colour, a message on the sign-in page and a banner over every
// page.
//
// The core holds what the contract needs: the settings, their validation
// and the audit event. Where they are kept is the Enterprise build's (the
// Store extension point): the Community build has none, so its console is
// always BastionOS's own.
package branding

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/su2626/bastionos/services/controlplane/internal/audit"
)

// Changed is the audit schema of a change or a reset of the branding,
// recorded in the system organization.
const Changed = "bastionos.audit.installation.branding_changed/v1"

// Limits.
const (
	MaxProductName  = 40
	MaxLoginMessage = 600
	MaxBannerText   = 160
	// MaxLogoBytes bounds each logo once decoded, MaxFaviconBytes the
	// favicon: the settings travel as one JSON document, under the API's
	// 1 MiB body limit.
	MaxLogoBytes    = 192 << 10
	MaxFaviconBytes = 64 << 10
)

// Banner levels.
const (
	BannerInfo     = "info"
	BannerWarning  = "warning"
	BannerCritical = "critical"
)

// Branding is the installation's branding. An empty field keeps
// BastionOS's own.
type Branding struct {
	ProductName string
	// Accent is "#rrggbb", lower case. The console derives from it, per
	// theme, the shades that keep text readable (WCAG AA): the colour
	// itself is never shown where it would not be.
	Accent string
	// Logo is for light backgrounds, LogoDark for dark ones; Favicon is
	// the browser tab's icon. Each is a data: URI (PNG, JPEG, WebP, SVG,
	// or ICO for the favicon).
	Logo, LogoDark, Favicon string
	// LoginMessage is shown on the sign-in page, in place of BastionOS's.
	LoginMessage string
	// BannerText, with BannerLevel, is shown over every page and on the
	// sign-in page.
	BannerText, BannerLevel string
	// UpdatedAt and UpdatedBy are the last change, nil and "" for none.
	UpdatedAt *time.Time
	UpdatedBy string
}

// Customized tells whether anything differs from BastionOS's own.
func (b Branding) Customized() bool {
	return b.ProductName != "" || b.Accent != "" || b.Logo != "" || b.LogoDark != "" || b.Favicon != "" ||
		b.LoginMessage != "" || b.BannerText != ""
}

// Store keeps the branding: the extension point the Enterprise build fills
// (ADR-0098, ADR-0104). Set and Reset record the Changed event in the same
// transaction, with ChangeData. Both are refused while the installation is
// frozen (panic mode), as every change is.
type Store interface {
	Get(ctx context.Context) (Branding, error)
	Set(ctx context.Context, next Branding, by audit.Actor) (Branding, error)
	Reset(ctx context.Context, by audit.Actor) (Branding, error)
}

// InvalidError says which field is refused, and why.
type InvalidError struct {
	Field, Reason string
}

func (e *InvalidError) Error() string { return "branding: " + e.Field + ": " + e.Reason }

// ErrInvalid is what errors.Is finds in every InvalidError.
var ErrInvalid = errors.New("branding: invalid")

// Is makes errors.Is(err, ErrInvalid) hold.
func (e *InvalidError) Is(target error) bool { return target == ErrInvalid }

func invalid(field, reason string) error { return &InvalidError{Field: field, Reason: reason} }

var accentRE = regexp.MustCompile(`^#[0-9a-f]{6}$`)

// Normalize trims the text fields, lowers the accent and checks every
// field. A banner text needs a level; a level without text is dropped.
func (b *Branding) Normalize() error {
	b.ProductName = strings.TrimSpace(b.ProductName)
	b.Accent = strings.ToLower(strings.TrimSpace(b.Accent))
	b.LoginMessage = strings.TrimSpace(strings.ReplaceAll(b.LoginMessage, "\r\n", "\n"))
	b.BannerText = strings.TrimSpace(b.BannerText)
	if err := text("product_name", b.ProductName, MaxProductName, false); err != nil {
		return err
	}
	if err := text("login_message", b.LoginMessage, MaxLoginMessage, true); err != nil {
		return err
	}
	if err := text("banner_text", b.BannerText, MaxBannerText, false); err != nil {
		return err
	}
	if b.Accent != "" && !accentRE.MatchString(b.Accent) {
		return invalid("accent", "a colour as #rrggbb")
	}
	switch {
	case b.BannerText == "":
		b.BannerLevel = ""
	case b.BannerLevel != BannerInfo && b.BannerLevel != BannerWarning && b.BannerLevel != BannerCritical:
		return invalid("banner_level", "info, warning or critical")
	}
	if err := image("logo", b.Logo, MaxLogoBytes, false); err != nil {
		return err
	}
	if err := image("logo_dark", b.LogoDark, MaxLogoBytes, false); err != nil {
		return err
	}
	return image("favicon", b.Favicon, MaxFaviconBytes, true)
}

// text refuses control characters (line breaks only where multiline) and
// more than max characters.
func text(field, s string, max int, multiline bool) error {
	if !utf8.ValidString(s) {
		return invalid(field, "not UTF-8")
	}
	if utf8.RuneCountInString(s) > max {
		return invalid(field, fmt.Sprintf("at most %d characters", max))
	}
	for _, r := range s {
		if r == '\n' && multiline {
			continue
		}
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') {
			return invalid(field, "control or direction characters")
		}
	}
	return nil
}

var imageTypes = map[string]func([]byte) bool{
	"image/png":     func(b []byte) bool { return bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")) },
	"image/jpeg":    func(b []byte) bool { return bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}) },
	"image/webp":    func(b []byte) bool { return len(b) > 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP" },
	"image/svg+xml": safeSVG,
}

func isICO(b []byte) bool { return bytes.HasPrefix(b, []byte{0, 0, 1, 0}) }

// image checks a data: URI: a known type whose bytes are that type, at
// most max bytes once decoded.
func image(field, uri string, max int, favicon bool) error {
	if uri == "" {
		return nil
	}
	mime, data, ok := Decode(uri)
	if !ok {
		return invalid(field, "a data: URI in base64")
	}
	if len(data) > max {
		return invalid(field, fmt.Sprintf("at most %d KiB", max>>10))
	}
	check := imageTypes[mime]
	if favicon && (mime == "image/x-icon" || mime == "image/vnd.microsoft.icon") {
		check = isICO
	}
	if check == nil {
		return invalid(field, "PNG, JPEG, WebP or SVG"+map[bool]string{true: " or ICO", false: ""}[favicon])
	}
	if !check(data) {
		return invalid(field, "the content is not a "+mime+" image, or holds scripts or links")
	}
	return nil
}

// Decode splits a "data:<type>;base64,<data>" URI.
func Decode(uri string) (mime string, data []byte, ok bool) {
	rest, found := strings.CutPrefix(uri, "data:")
	if !found {
		return "", nil, false
	}
	head, payload, found := strings.Cut(rest, ",")
	if !found {
		return "", nil, false
	}
	mime, found = strings.CutSuffix(strings.ToLower(head), ";base64")
	if !found {
		return "", nil, false
	}
	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(data) == 0 {
		return "", nil, false
	}
	return mime, data, true
}

// The SVG allow-list: the elements a logo needs to draw shapes, text and
// gradients, and nothing that runs, animates, styles from a sheet, links
// out or embeds foreign content. Anything else is refused, unknown
// elements included.
var svgElements = map[string]bool{
	"svg": true, "g": true, "path": true, "rect": true, "circle": true, "ellipse": true, "line": true,
	"polyline": true, "polygon": true, "text": true, "tspan": true, "defs": true, "linearGradient": true,
	"radialGradient": true, "stop": true, "clipPath": true, "mask": true, "title": true, "desc": true,
	// a and image keep a reference only inside the document (a, image)
	// or to an embedded raster image (image).
	"a": true, "image": true,
}

const (
	svgNS   = "http://www.w3.org/2000/svg"
	xlinkNS = "http://www.w3.org/1999/xlink"
	xmlNS   = "http://www.w3.org/XML/1998/namespace"
)

var (
	svgLocalRef = regexp.MustCompile(`^#[A-Za-z_][A-Za-z0-9_.:-]*$`)
	svgDataImg  = regexp.MustCompile(`^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=\s]+$`)
	cssEscape   = regexp.MustCompile(`\\(?:([0-9a-fA-F]{1,6})[ \t\n\r\f]?|\r\n|([\s\S]))`)
	cssURL      = regexp.MustCompile(`url\(([^)]*)\)?`)
)

// safeSVG accepts an SVG that runs nothing and loads nothing. It walks
// the document with an XML parser, so entities are decoded as a browser
// would decode them, and checks every element and attribute against an
// allow-list: no script, animation, style sheet, event handler, foreign
// content or DTD, and no reference outside the document but to an
// embedded PNG, JPEG or WebP image. The console only shows logos as
// <img>, where a browser runs no script anyway; this is defence in depth
// for whoever saves the file and opens it.
func safeSVG(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	// One byte-order mark before the document is how some editors save it.
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	depth, roots := 0, 0
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return depth == 0 && roots == 1
		}
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
				if roots > 1 || t.Name.Local != "svg" {
					return false
				}
			}
			depth++
			if !svgElement(t) {
				return false
			}
		case xml.EndElement:
			depth--
		case xml.ProcInst:
			if t.Target != "xml" {
				return false
			}
		case xml.Directive:
			// DOCTYPE, ENTITY and the like.
			return false
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) != 0 {
				return false
			}
		}
	}
}

func svgElement(e xml.StartElement) bool {
	if (e.Name.Space != "" && e.Name.Space != svgNS) || !svgElements[e.Name.Local] {
		return false
	}
	for _, a := range e.Attr {
		local := a.Name.Local
		switch {
		case a.Name.Space == "xmlns" || (a.Name.Space == "" && local == "xmlns"):
			continue // a namespace declaration
		case strings.HasPrefix(strings.ToLower(local), "on"):
			return false
		case a.Name.Space == xmlNS || a.Name.Space == "xml":
			if local != "space" && local != "lang" {
				return false // xml:base among others
			}
			continue
		case local == "href" && (a.Name.Space == "" || a.Name.Space == xlinkNS):
			ref := strings.TrimSpace(a.Value)
			if !svgLocalRef.MatchString(ref) && (e.Name.Local != "image" || !svgDataImg.MatchString(ref)) {
				return false
			}
			continue
		case a.Name.Space != "":
			return false // xlink:show, foreign attributes
		}
		if !safeCSSValue(a.Value) {
			return false
		}
	}
	return true
}

// safeCSSValue checks an attribute's value as CSS once its escapes are
// decoded: url() only to an element of the document, no import, no
// script.
func safeCSSValue(v string) bool {
	v = strings.ToLower(cssUnescape(v))
	for _, bad := range []string{"javascript:", "@import", "expression(", "image-set(", "src("} {
		if strings.Contains(v, bad) {
			return false
		}
	}
	for _, m := range cssURL.FindAllStringSubmatch(v, -1) {
		ref := strings.Trim(strings.TrimSpace(m[1]), `"'`)
		if !svgLocalRef.MatchString(ref) {
			return false
		}
	}
	return true
}

// cssUnescape decodes CSS escapes: a backslash and 1 to 6 hex digits
// (and one white space after them), or a backslash and any other
// character, which stands for itself.
func cssUnescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return cssEscape.ReplaceAllStringFunc(s, func(m string) string {
		sub := cssEscape.FindStringSubmatch(m)
		switch {
		case sub[1] != "":
			n, _ := strconv.ParseUint(sub[1], 16, 32)
			if n == 0 || n > unicode.MaxRune || (n >= 0xd800 && n <= 0xdfff) {
				return "\uFFFD"
			}
			return string(rune(n))
		case sub[2] != "":
			return sub[2]
		}
		return "" // an escaped line break
	})
}

// ChangeData is the Data of a Changed event: the fields that changed,
// with the texts and the colour from and to, and only a digest of the
// images.
func ChangeData(prev, next Branding) map[string]any {
	d := map[string]any{}
	field := func(name, a, b string) {
		if a != b {
			d[name] = map[string]any{"from": a, "to": b}
		}
	}
	img := func(name, a, b string) {
		if a != b {
			d[name] = map[string]any{"from": digest(a), "to": digest(b)}
		}
	}
	field("product_name", prev.ProductName, next.ProductName)
	field("accent", prev.Accent, next.Accent)
	field("login_message", prev.LoginMessage, next.LoginMessage)
	field("banner_text", prev.BannerText, next.BannerText)
	field("banner_level", prev.BannerLevel, next.BannerLevel)
	img("logo", prev.Logo, next.Logo)
	img("logo_dark", prev.LogoDark, next.LogoDark)
	img("favicon", prev.Favicon, next.Favicon)
	return d
}

func digest(uri string) string {
	if uri == "" {
		return ""
	}
	h := sha256.Sum256([]byte(uri))
	return "sha256:" + hex.EncodeToString(h[:])
}
