// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package release fetches and verifies the Enterprise archive of a version
// for `bastionos upgrade --edition` (ADR-0098 §6): the Control Center
// checks the license and answers short-lived links to the archive, its
// manifest and the manifest's signature; this package checks the signature
// against the release key compiled in, then the archive's SHA-256 against
// the manifest. Nothing is loaded into Docker here: the CLI does it once
// the files are verified.
package release

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// signingKey is the public key of the Enterprise releases, the same as
// bastionos-premium's enterprise/release-signing.pub.
//
//go:embed release-signing.pub
var signingKey []byte

// Manifest is what bastionos-premium's CI writes next to an archive.
type Manifest struct {
	Version      string   `json:"version"`
	Archive      string   `json:"archive"`
	SHA256       string   `json:"sha256"`
	Revision     string   `json:"revision"`
	CoreRevision string   `json:"core_revision"`
	Editions     []string `json:"editions"`
	Images       []Image  `json:"images"`
}

// Image is an image of the archive, by name and Docker image ID.
type Image struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// Files are the names of a release's files in a directory.
const (
	ManifestFile  = "manifest.json"
	SignatureFile = "manifest.json.sig"
)

const maxManifest = 64 << 10

var (
	versionRE = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,64})?$`)
	archiveRE = regexp.MustCompile(`^bastionos-enterprise-[0-9A-Za-z.-]{1,80}\.tar\.gz$`)
	digestRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	imageRE   = regexp.MustCompile(`^bastionos/[a-z0-9-]{1,64}-enterprise:[0-9A-Za-z.-]{1,80}$`)
	imageIDRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Channel is the version to ask the Control Center for, given the core's
// version: a release, or main for the builds of main.
func Channel(core string) (string, error) {
	switch {
	case core == "main":
		return "main", nil
	case versionRE.MatchString(strings.TrimPrefix(core, "v")):
		return strings.TrimPrefix(core, "v"), nil
	}
	return "", fmt.Errorf("no Enterprise archive for version %q", core)
}

// matches reports whether the manifest's version is the one asked for.
func matches(asked, got string) bool {
	if asked == "main" {
		return strings.HasPrefix(got, "0.0.0-main.") && versionRE.MatchString(got)
	}
	return asked == got
}

// Verify checks manifest against its signature (cosign sign-blob: base64 of
// an ASN.1 ECDSA signature over the manifest's SHA-256) and returns the
// manifest of version v.
func Verify(manifest, signature []byte, v string) (Manifest, error) {
	return verifyWith(signingKey, manifest, signature, v)
}

func verifyWith(keyPEM, manifest, signature []byte, v string) (Manifest, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return Manifest{}, errors.New("release key: not PEM")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Manifest{}, fmt.Errorf("release key: %w", err)
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return Manifest{}, errors.New("release key: not ECDSA")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(signature)))
	if err != nil {
		return Manifest{}, errors.New("signature: not base64")
	}
	sum := sha256.Sum256(manifest)
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return Manifest{}, errors.New("the manifest's signature does not verify: not a BastionOS release")
	}
	var m Manifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if !archiveRE.MatchString(m.Archive) || !digestRE.MatchString(m.SHA256) || len(m.Images) == 0 {
		return Manifest{}, errors.New("manifest: archive, sha256 or images missing")
	}
	for _, im := range m.Images {
		if !imageRE.MatchString(im.Name) || !imageIDRE.MatchString(im.ID) || !strings.HasSuffix(im.Name, ":"+m.Version) {
			return Manifest{}, fmt.Errorf("manifest: image %q", im.Name)
		}
	}
	// A signed manifest of another version is refused: an old archive
	// would otherwise pass for a new one.
	if !matches(v, m.Version) {
		return Manifest{}, fmt.Errorf("manifest of version %s, %s expected", m.Version, v)
	}
	return m, nil
}

// CheckArchive checks the archive at path against the manifest's digest.
func CheckArchive(path string, m Manifest) error {
	f, err := os.Open(path) // #nosec G304 -- the release directory the operator gives
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return fmt.Errorf("%s: its SHA-256 is not the manifest's", filepath.Base(path))
	}
	return nil
}

// VerifyDir verifies a release downloaded by hand from the portal (an
// installation without Internet access, bastionos upgrade --bundle): dir
// holds the manifest, its signature and the archive.
func VerifyDir(dir, v string) (Manifest, error) {
	man, err := readSmall(filepath.Join(dir, ManifestFile))
	if err != nil {
		return Manifest{}, err
	}
	sig, err := readSmall(filepath.Join(dir, SignatureFile))
	if err != nil {
		return Manifest{}, err
	}
	m, err := Verify(man, sig, v)
	if err != nil {
		return Manifest{}, err
	}
	return m, CheckArchive(filepath.Join(dir, m.Archive), m)
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- the release directory the operator gives
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err == nil && len(b) > maxManifest {
		err = fmt.Errorf("%s: too large", filepath.Base(path))
	}
	return b, err
}

// Links is the Control Center's answer (ADR-0008 of the Control Center).
type Links struct {
	Version string `json:"version"`
	Links   struct {
		Archive   string `json:"archive"`
		Manifest  string `json:"manifest"`
		Signature string `json:"signature"`
	} `json:"links"`
}

// Refused is the Control Center's refusal, with what to tell the operator.
type Refused struct {
	Status int
	Detail string
}

func (r *Refused) Error() string {
	return fmt.Sprintf("the Control Center refused (%d): %s", r.Status, r.Detail)
}

// Fetcher downloads a release through the Control Center.
type Fetcher struct {
	// ControlCenter is the Control Center's public address.
	ControlCenter string
	Client        *http.Client
	// key replaces the release key: tests only.
	key []byte
}

// Fetch asks the Control Center for the links of version v, presenting the
// license document and the installation ID, downloads the three files
// into dir and verifies them. The archive is written under its own name.
func (f Fetcher) Fetch(ctx context.Context, licenseDoc []byte, installationID, v, dir string) (Manifest, error) {
	if len(licenseDoc) == 0 {
		return Manifest{}, errors.New("no license is imported: import it in the console (Settings > License) first")
	}
	if !secureAddress(f.ControlCenter) {
		return Manifest{}, fmt.Errorf("control center %q: an https:// address is required", f.ControlCenter)
	}
	c := f.Client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Minute}
	}
	body, _ := json.Marshal(map[string]string{"license": string(licenseDoc), "installation_id": installationID, "version": v})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(f.ControlCenter, "/")+"/releases/v1/links", bytes.NewReader(body))
	if err != nil {
		return Manifest{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return Manifest{}, fmt.Errorf("control center: %w", err)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest))
	_ = resp.Body.Close()
	if err != nil {
		return Manifest{}, err
	}
	if resp.StatusCode != http.StatusOK {
		var p struct {
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(raw, &p)
		if p.Detail == "" {
			p.Detail = http.StatusText(resp.StatusCode)
		}
		return Manifest{}, &Refused{Status: resp.StatusCode, Detail: p.Detail}
	}
	var l Links
	if err := json.Unmarshal(raw, &l); err != nil || l.Links.Archive == "" || l.Links.Manifest == "" || l.Links.Signature == "" {
		return Manifest{}, errors.New("control center: an answer without links")
	}
	man, err := download(ctx, c, l.Links.Manifest, maxManifest)
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	sig, err := download(ctx, c, l.Links.Signature, maxManifest)
	if err != nil {
		return Manifest{}, fmt.Errorf("signature: %w", err)
	}
	key := f.key
	if key == nil {
		key = signingKey
	}
	m, err := verifyWith(key, man, sig, v)
	if err != nil {
		return Manifest{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), man, 0o600); err != nil {
		return Manifest{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, SignatureFile), sig, 0o600); err != nil {
		return Manifest{}, err
	}
	if err := downloadFile(ctx, c, l.Links.Archive, filepath.Join(dir, m.Archive)); err != nil {
		return Manifest{}, fmt.Errorf("archive: %w", err)
	}
	return m, CheckArchive(filepath.Join(dir, m.Archive), m)
}

// secureAddress reports whether the license may be sent to u: HTTPS, or
// plain HTTP to a loopback address only (tests, a local proxy).
func secureAddress(u string) bool {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" || p.User != nil {
		return false
	}
	switch p.Scheme {
	case "https":
		return true
	case "http":
		h := p.Hostname()
		if h == "localhost" {
			return true
		}
		ip := net.ParseIP(h)
		return ip != nil && ip.IsLoopback()
	}
	return false
}

func get(ctx context.Context, c *http.Client, link string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("download answered %d", resp.StatusCode)
	}
	return resp, nil
}

func download(ctx context.Context, c *http.Client, link string, limit int64) ([]byte, error) {
	resp, err := get(ctx, c, link)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("too large")
	}
	return b, err
}

// maxArchive bounds an archive: the Enterprise images are a few hundred
// megabytes.
const maxArchive = 8 << 30

func downloadFile(ctx context.Context, c *http.Client, link, path string) error {
	resp, err := get(ctx, c, link)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	tmp := path + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- in the release directory the operator gives
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(resp.Body, maxArchive+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > maxArchive {
		err = errors.New("too large")
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
