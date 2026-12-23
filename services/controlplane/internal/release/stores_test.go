// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// saveArchive builds the small files of a docker save archive (Docker 25
// and later): blobs under their digest, index.json last.
type saveArchive struct {
	files map[string][]byte
	order []string
}

func (a *saveArchive) blob(b []byte) string {
	sum := sha256.Sum256(b)
	h := hex.EncodeToString(sum[:])
	a.add("blobs/sha256/"+h, b)
	return "sha256:" + h
}

func (a *saveArchive) add(name string, b []byte) {
	if a.files == nil {
		a.files = map[string][]byte{}
	}
	a.files[name] = b
	a.order = append(a.order, name)
}

func (a *saveArchive) tar(t *testing.T, gz bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.Writer = &buf
	var z *gzip.Writer
	if gz {
		z = gzip.NewWriter(&buf)
		w = z
	}
	tw := tar.NewWriter(w)
	for _, n := range a.order {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(a.files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(a.files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if z != nil {
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func desc(mediaType, digest, name string) map[string]any {
	d := map[string]any{"mediaType": mediaType, "digest": digest, "size": 1}
	if name != "" {
		d["annotations"] = map[string]string{"io.containerd.image.name": "docker.io/" + name, "org.opencontainers.image.ref.name": "1.6.3"}
	}
	return d
}

const (
	ociManifestType = "application/vnd.oci.image.manifest.v1+json"
	ociIndexType    = "application/vnd.oci.image.index.v1+json"
	ociConfigType   = "application/vnd.oci.image.config.v1+json"
)

func TestStoreDigests(t *testing.T) {
	var a saveArchive
	a.add("blobs/sha256/"+strings.Repeat("aa", 32), []byte("a layer"))
	// The control plane, saved from a containerd image store: index.json
	// names an image index, whose attestation manifest is not saved.
	cpCfg := a.blob([]byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers"}}`))
	cpMan := a.blob(mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": ociManifestType, "config": desc(ociConfigType, cpCfg, "")}))
	cpIdx := a.blob(mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": ociIndexType, "manifests": []any{
		desc(ociManifestType, "sha256:"+strings.Repeat("bb", 32), ""), desc(ociManifestType, cpMan, "")}}))
	// The SSH gateway, saved from a classic store: index.json names the
	// image manifest.
	gwCfg := a.blob([]byte(`{"architecture":"amd64","os":"linux","config":{}}`))
	gwMan := a.blob(mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": ociManifestType, "config": desc(ociConfigType, gwCfg, "")}))
	// The relay entry's manifest names another config than the signed
	// manifest: its digest is not accepted.
	otherCfg := a.blob([]byte(`{"architecture":"amd64","os":"linux","other":true}`))
	reMan := a.blob(mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": ociManifestType, "config": desc(ociConfigType, otherCfg, "")}))
	// A blob whose file name is not its digest is not read.
	a.add("blobs/sha256/"+strings.Repeat("cc", 32), []byte(`{"schemaVersion":2,"config":{"digest":"`+gwCfg+`"}}`))
	a.add("index.json", mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": ociIndexType, "manifests": []any{
		desc(ociIndexType, cpIdx, "bastionos/controlplane-enterprise:1.6.3"),
		desc(ociManifestType, gwMan, "bastionos/ssh-gateway-enterprise:1.6.3"),
		desc(ociManifestType, reMan, "bastionos/relay-entry-enterprise:1.6.3"),
		desc(ociManifestType, "sha256:"+strings.Repeat("cc", 32), "bastionos/access-relay-enterprise:1.6.3"),
		desc(ociManifestType, gwMan, "bastionos/site-connector-enterprise:1.6.2"),
		desc(ociManifestType, gwMan, "postgres:17"),
	}}))
	a.add("manifest.json", []byte(`[]`))
	m := Manifest{Version: "1.6.3", Images: []Image{
		{Name: "bastionos/controlplane-enterprise:1.6.3", ID: cpCfg},
		{Name: "bastionos/ssh-gateway-enterprise:1.6.3", ID: gwCfg},
		{Name: "bastionos/relay-entry-enterprise:1.6.3", ID: gwCfg},
		{Name: "bastionos/access-relay-enterprise:1.6.3", ID: gwCfg},
		{Name: "bastionos/site-connector-enterprise:1.6.3", ID: gwCfg},
	}}
	want := map[string][]string{
		"bastionos/controlplane-enterprise:1.6.3": {cpIdx},
		"bastionos/ssh-gateway-enterprise:1.6.3":  {gwMan},
	}
	for _, gz := range []bool{false, true} {
		got, err := storeDigests(bytes.NewReader(a.tar(t, gz)), m)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("gzip %v: %v %v, want %v", gz, got, err, want)
		}
	}

	// Through a file, as the CLI asks.
	path := filepath.Join(t.TempDir(), "bastionos-enterprise-1.6.3.tar.gz")
	if err := os.WriteFile(path, a.tar(t, true), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := StoreDigests(path, m); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("file: %v %v", got, err)
	}

	// An archive without index.json (a Docker before 25), or that is not
	// a tar: only the config digests.
	var old saveArchive
	old.blob([]byte(`{}`))
	old.add("manifest.json", []byte(`[]`))
	for name, b := range map[string][]byte{"no index.json": old.tar(t, true), "not a tar": []byte("the archive")} {
		if got, err := storeDigests(bytes.NewReader(b), m); err != nil || len(got) != 0 {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}
