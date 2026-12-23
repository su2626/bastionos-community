// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package release

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
)

// The ID Docker gives a loaded image depends on its image store (ADR-0158):
// the classic store gives the config digest, which is what the manifest's
// Image.ID holds; the containerd image store (the default of a recent
// Docker installed from scratch) gives the digest of the descriptor that
// the archive's index.json names for the tag, an image manifest or an
// image index. StoreDigests reads the second one from the archive, once its
// SHA-256 has been checked, and keeps it only when it leads to the config
// the signed manifest names: the CLI then accepts either ID, and a loaded
// image whose content is not the manifest's is still refused.

// maxSmallBlob bounds the blobs kept in memory while the archive is read:
// index.json and the image manifests, indexes and configs are a few
// kilobytes; the layers are skipped.
const (
	maxSmallBlob  = 1 << 20
	maxSmallTotal = 32 << 20
)

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Annotations map[string]string `json:"annotations"`
}

type ociIndex struct {
	Manifests []descriptor `json:"manifests"`
}

// ociManifest is an image manifest (Config set) or an image index
// (Manifests set).
type ociManifest struct {
	Config    descriptor   `json:"config"`
	Manifests []descriptor `json:"manifests"`
}

// StoreDigests returns, for each image of m, the IDs a containerd image
// store gives it once the archive at path is loaded, each one checked to
// lead to the image's config. An archive without index.json (written by a
// Docker before 25) gives none: only the config digest is then accepted.
func StoreDigests(path string, m Manifest) (map[string][]string, error) {
	f, err := os.Open(path) // #nosec G304 -- the release directory the operator gives, already checked
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return storeDigests(f, m)
}

func storeDigests(r io.Reader, m Manifest) (map[string][]string, error) {
	br := bufio.NewReader(r)
	var src io.Reader = br
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		z, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer func() { _ = z.Close() }()
		src = z
	}
	blobs := map[string][]byte{}
	var index []byte
	total := 0
	tr := tar.NewReader(src)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if len(blobs) == 0 && index == nil {
				// Not a docker save archive: nothing more than the
				// config digest to accept.
				return map[string][]string{}, nil
			}
			return nil, err
		}
		if h.Typeflag != tar.TypeReg || h.Size > maxSmallBlob {
			continue
		}
		name := strings.TrimPrefix(h.Name, "./")
		hexDigest := ""
		switch {
		case name == "index.json":
		case strings.HasPrefix(name, "blobs/sha256/") && digestRE.MatchString(strings.TrimPrefix(name, "blobs/sha256/")):
			hexDigest = strings.TrimPrefix(name, "blobs/sha256/")
		default:
			continue
		}
		if total += int(h.Size); total > maxSmallTotal {
			return nil, errors.New("archive: too many small files")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxSmallBlob+1))
		if err != nil {
			return nil, err
		}
		if hexDigest == "" {
			index = b
			continue
		}
		// A blob is kept under the digest of its content, whatever its
		// file name says.
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) == hexDigest {
			blobs["sha256:"+hexDigest] = b
		}
	}
	out := map[string][]string{}
	if index == nil {
		return out, nil
	}
	var idx ociIndex
	if err := json.Unmarshal(index, &idx); err != nil {
		return nil, errors.New("archive: index.json is not an OCI index")
	}
	want := map[string]string{}
	for _, im := range m.Images {
		want[im.Name] = im.ID
	}
	for _, d := range idx.Manifests {
		name := strings.TrimPrefix(d.Annotations["io.containerd.image.name"], "docker.io/")
		cfg, ok := want[name]
		if !ok || !imageIDRE.MatchString(d.Digest) || d.Digest == cfg {
			continue
		}
		if leadsTo(blobs, d.Digest, cfg, 0) && !contains(out[name], d.Digest) {
			out[name] = append(out[name], d.Digest)
		}
	}
	return out, nil
}

// leadsTo reports whether the manifest or index blob digest, in the
// archive, names config cfg: an image manifest whose config it is, or an
// index one of whose manifests in the archive is such a manifest. The
// manifests of other platforms or attestations an index names may be
// absent from the archive: they are skipped.
func leadsTo(blobs map[string][]byte, digest, cfg string, depth int) bool {
	b, ok := blobs[digest]
	if !ok || depth > 2 {
		return false
	}
	var mf ociManifest
	if err := json.Unmarshal(b, &mf); err != nil {
		return false
	}
	if mf.Config.Digest != "" {
		return mf.Config.Digest == cfg
	}
	for _, c := range mf.Manifests {
		if leadsTo(blobs, c.Digest, cfg, depth+1) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
