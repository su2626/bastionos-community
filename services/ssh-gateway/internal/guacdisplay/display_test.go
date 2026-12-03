// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package guacdisplay

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"testing"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
)

func apply(t *testing.T, d *Display, ins ...guac.Instruction) {
	t.Helper()
	for _, in := range ins {
		if _, err := d.Apply(in); err != nil {
			t.Fatalf("%s: %v", in.Opcode, err)
		}
	}
}

func TestDrawsAndReportsFrames(t *testing.T) {
	d := New(8, 8)
	apply(t, d, guac.New("size", "0", "32", "16"))
	if w, h := d.Size(); w != 32 || h != 16 {
		t.Fatalf("size %dx%d", w, h)
	}
	if _, resized := d.TakeFrame(); !resized {
		t.Fatal("resize not reported")
	}
	// A red rectangle drawn over.
	apply(t, d, guac.New("rect", "0", "2", "2", "4", "4"), guac.New("cfill", "14", "0", "255", "0", "0", "255"))
	rects, _ := d.TakeFrame()
	if c := d.Screen().RGBAAt(3, 3); c != (color.RGBA{R: 255, A: 255}) {
		t.Fatalf("pixel %+v", c)
	}
	if len(rects) == 0 || !rects[0].Overlaps(image.Rect(2, 2, 6, 6)) {
		t.Fatalf("rects %v", rects)
	}
	// A PNG streamed in blobs.
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	for i := range img.Pix {
		img.Pix[i] = 0x80
	}
	img.Pix[3], img.Pix[7], img.Pix[11], img.Pix[15] = 255, 255, 255, 255
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	enc := base64.StdEncoding.EncodeToString(b.Bytes())
	apply(t, d, guac.New("img", "1", "14", "0", "image/png", "10", "10"), guac.New("blob", "1", enc[:4]), guac.New("blob", "1", enc[4:]), guac.New("end", "1"))
	d.TakeFrame()
	if c := d.Screen().RGBAAt(11, 11); c.R != 0x80 || c.A != 255 {
		t.Fatalf("image pixel %+v", c)
	}
	// A copy of the red square.
	apply(t, d, guac.New("copy", "0", "2", "2", "2", "2", "12", "0", "20", "4"))
	d.TakeFrame()
	if c := d.Screen().RGBAAt(21, 5); c.R != 255 {
		t.Fatalf("copied pixel %+v", c)
	}
	if sync, err := d.Apply(guac.New("sync", "1")); err != nil || !sync {
		t.Fatal("sync")
	}
}

func TestRefusesBadInput(t *testing.T) {
	d := New(8, 8)
	for _, in := range []guac.Instruction{
		guac.New("size", "0", "x", "1"),
		guac.New("size", "0", "100000", "100000"),
		guac.New("copy", "0", "1"),
	} {
		if _, err := d.Apply(in); err == nil {
			t.Errorf("%v accepted", in)
		}
	}
}
