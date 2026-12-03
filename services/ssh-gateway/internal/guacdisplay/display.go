// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

// Package guacdisplay draws what guacd sends a Guacamole client: layers
// and buffers, images, copies, filled rectangles and the cursor (the
// drawing instructions of the Guacamole protocol that guacd's display
// sends for RDP and VNC). It keeps the screen, the default layer with the
// visible layers over it, so that a native RDP client can be sent what
// changed at each frame (ADR-0109).
package guacdisplay

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"slices"
	"strconv"

	"github.com/su2626/bastionos/services/ssh-gateway/internal/guac"
)

// Limits.
const (
	// MaxSide bounds a layer's width and height.
	MaxSide = 8192
	// maxPixels bounds the pixels of all layers together.
	maxPixels = 48 << 20
	// maxImage bounds the encoded bytes of one image.
	maxImage   = 16 << 20
	maxStreams = 64
	// maxDirty is how many separate rectangles a frame keeps before
	// merging them.
	maxDirty = 32
)

// Composite modes (the Guacamole channel masks): bit 0x1 keeps the
// destination where the source is (RIN), 0x2 where it is not (ROUT), 0x4
// draws the source where the destination is (IN), 0x8 where it is not
// (OUT).
const (
	maskRIN  = 0x1
	maskROUT = 0x2
	maskIN   = 0x4
	maskOUT  = 0x8
	// MaskOver is source over destination; MaskSrc replaces.
	MaskOver = maskIN | maskOUT | maskROUT
	MaskSrc  = maskIN | maskOUT
)

// ErrLimit is a drawing beyond the limits.
var ErrLimit = errors.New("guacdisplay: beyond the limits")

type layer struct {
	img     *image.RGBA
	parent  int
	x, y, z int
	opacity uint8
	path    []image.Rectangle
}

type stream struct {
	layer, mask, x, y int
	data              []byte // base64 still
}

// Display is the state of a Guacamole display.
type Display struct {
	layers  map[int]*layer
	streams map[string]*stream
	pixels  int

	screen *image.RGBA
	dirty  []image.Rectangle

	// Cursor is the pointer's image and hot spot, CursorChanged set when a
	// frame changed it.
	Cursor        *image.RGBA
	HotX, HotY    int
	CursorChanged bool
	resized       bool
}

// New returns an empty display of width x height.
func New(width, height int) *Display {
	d := &Display{layers: map[int]*layer{}, streams: map[string]*stream{}}
	d.layers[0] = &layer{img: image.NewRGBA(image.Rect(0, 0, width, height)), opacity: 0xff}
	d.pixels = width * height
	d.screen = image.NewRGBA(image.Rect(0, 0, width, height))
	return d
}

// Size is the default layer's size, the screen's.
func (d *Display) Size() (int, int) {
	b := d.layers[0].img.Bounds()
	return b.Dx(), b.Dy()
}

// Screen is the composed screen; valid until the next Apply.
func (d *Display) Screen() *image.RGBA { return d.screen }

// TakeFrame returns the parts of the screen that changed since the last
// call, composed, and whether the screen changed size (then all of it
// changed).
func (d *Display) TakeFrame() (rects []image.Rectangle, resized bool) {
	if d.resized {
		w, h := d.Size()
		d.screen = image.NewRGBA(image.Rect(0, 0, w, h))
		d.dirty = []image.Rectangle{d.screen.Bounds()}
	}
	for _, r := range d.dirty {
		d.compose(r)
	}
	rects, resized = d.dirty, d.resized
	d.dirty, d.resized = nil, false
	return rects, resized
}

// Invalidate marks r of the screen changed (all of it when empty).
func (d *Display) Invalidate(r image.Rectangle) {
	if r.Empty() {
		r = d.screen.Bounds()
	}
	d.markScreen(r)
}

func (d *Display) markScreen(r image.Rectangle) {
	r = r.Intersect(d.screen.Bounds())
	if r.Empty() {
		return
	}
	for i, o := range d.dirty {
		if o.Overlaps(r) || adjacent(o, r) {
			d.dirty[i] = o.Union(r)
			return
		}
	}
	d.dirty = append(d.dirty, r)
	if len(d.dirty) > maxDirty {
		u := d.dirty[0]
		for _, o := range d.dirty[1:] {
			u = u.Union(o)
		}
		d.dirty = []image.Rectangle{u}
	}
}

func adjacent(a, b image.Rectangle) bool {
	return (a.Min.Y == b.Min.Y && a.Max.Y == b.Max.Y && (a.Max.X == b.Min.X || b.Max.X == a.Min.X)) ||
		(a.Min.X == b.Min.X && a.Max.X == b.Max.X && (a.Max.Y == b.Min.Y || b.Max.Y == a.Min.Y))
}

// visible reports whether layer i is drawn on the screen, and where its
// origin is there.
func (d *Display) visible(i int) (image.Point, bool) {
	var at image.Point
	for range 16 {
		if i == 0 {
			return at, true
		}
		if i < 0 {
			return at, false
		}
		l := d.layers[i]
		if l == nil {
			return at, false
		}
		at = at.Add(image.Pt(l.x, l.y))
		i = l.parent
	}
	return at, false
}

// changed marks r of layer i changed.
func (d *Display) changed(i int, r image.Rectangle) {
	if at, ok := d.visible(i); ok {
		d.markScreen(r.Add(at))
	}
}

// compose draws r of the screen: black, the default layer, then the
// visible layers by depth.
func (d *Display) compose(r image.Rectangle) {
	draw.Draw(d.screen, r, image.Black, image.Point{}, draw.Src)
	draw.Draw(d.screen, r, d.layers[0].img, r.Min, draw.Over)
	var others []int
	for i := range d.layers {
		if i > 0 {
			if _, ok := d.visible(i); ok {
				others = append(others, i)
			}
		}
	}
	slices.SortFunc(others, func(a, b int) int {
		if d.layers[a].z != d.layers[b].z {
			return d.layers[a].z - d.layers[b].z
		}
		return a - b
	})
	for _, i := range others {
		l := d.layers[i]
		at, _ := d.visible(i)
		dst := l.img.Bounds().Add(at).Intersect(r)
		if dst.Empty() || l.opacity == 0 {
			continue
		}
		var m image.Image
		if l.opacity < 0xff {
			m = image.NewUniform(color.Alpha{A: l.opacity})
		}
		draw.DrawMask(d.screen, dst, l.img, dst.Min.Sub(at), m, image.Point{}, draw.Over)
	}
	// The screen is opaque.
	for y := r.Min.Y; y < r.Max.Y; y++ {
		i := d.screen.PixOffset(r.Min.X, y)
		for x := r.Min.X; x < r.Max.X; x++ {
			d.screen.Pix[i+3] = 0xff
			i += 4
		}
	}
}

// layer returns layer i, made when missing (a buffer starts empty, a
// visible layer at the default layer's size).
func (d *Display) layer(i int) (*layer, error) {
	if l := d.layers[i]; l != nil {
		return l, nil
	}
	if len(d.layers) >= 256 {
		return nil, ErrLimit
	}
	w, h := 0, 0
	if i > 0 {
		w, h = d.Size()
	}
	if d.pixels+w*h > maxPixels {
		return nil, ErrLimit
	}
	d.pixels += w * h
	l := &layer{img: image.NewRGBA(image.Rect(0, 0, w, h)), opacity: 0xff}
	d.layers[i] = l
	return l, nil
}

// resize makes layer i width x height, keeping what fits; a buffer grows
// as drawings reach past it.
func (d *Display) resize(i, width, height int) error {
	if width < 0 || height < 0 || width > MaxSide || height > MaxSide {
		return ErrLimit
	}
	l, err := d.layer(i)
	if err != nil {
		return err
	}
	old := l.img.Bounds()
	if old.Dx() == width && old.Dy() == height {
		return nil
	}
	if d.pixels-old.Dx()*old.Dy()+width*height > maxPixels {
		return ErrLimit
	}
	d.pixels += width*height - old.Dx()*old.Dy()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	draw.Draw(img, img.Bounds(), l.img, image.Point{}, draw.Src)
	l.img = img
	if i == 0 {
		d.resized = true
	} else {
		d.changed(i, old.Union(img.Bounds()))
	}
	return nil
}

// grow makes a buffer large enough for r.
func (d *Display) grow(i int, r image.Rectangle) error {
	l, err := d.layer(i)
	if err != nil {
		return err
	}
	if i >= 0 {
		return nil
	}
	b := l.img.Bounds()
	if r.Max.X <= b.Max.X && r.Max.Y <= b.Max.Y {
		return nil
	}
	return d.resize(i, max(b.Max.X, r.Max.X), max(b.Max.Y, r.Max.Y))
}

// Apply draws one instruction; sync is true at the end of a frame (a sync
// instruction, to be answered with the same timestamp once the frame is
// shown).
func (d *Display) Apply(in guac.Instruction) (sync bool, err error) {
	a := in.Args
	ints := func(from, n int) ([]int, bool) {
		if len(a) < from+n {
			return nil, false
		}
		v := make([]int, n)
		for k := range n {
			x, err := strconv.Atoi(a[from+k])
			if err != nil || x < -MaxSide*4 || x > MaxSide*4 {
				return nil, false
			}
			v[k] = x
		}
		return v, true
	}
	bad := fmt.Errorf("guacdisplay: unreadable %s", in.Opcode)
	switch in.Opcode {
	case "sync":
		return true, nil
	case "size":
		v, ok := ints(0, 3)
		if !ok {
			return false, bad
		}
		return false, d.resize(v[0], v[1], v[2])
	case "img":
		// img stream mask layer mimetype x y
		if len(a) < 6 {
			return false, bad
		}
		v1, ok1 := ints(1, 2)
		v2, ok2 := ints(4, 2)
		if !ok1 || !ok2 {
			return false, bad
		}
		if len(d.streams) >= maxStreams {
			return false, ErrLimit
		}
		d.streams[a[0]] = &stream{mask: v1[0], layer: v1[1], x: v2[0], y: v2[1]}
	case "blob":
		if len(a) < 2 {
			return false, bad
		}
		if s := d.streams[a[0]]; s != nil {
			if len(s.data)+len(a[1]) > maxImage*4/3+4 {
				return false, ErrLimit
			}
			s.data = append(s.data, a[1]...)
		}
	case "end":
		if len(a) < 1 {
			return false, bad
		}
		s := d.streams[a[0]]
		delete(d.streams, a[0])
		if s == nil {
			return false, nil
		}
		return false, d.image(s)
	case "copy":
		// copy srclayer sx sy w h mask dstlayer dx dy
		v, ok := ints(0, 9)
		if !ok {
			return false, bad
		}
		return false, d.copy(v[0], image.Rect(v[1], v[2], v[1]+v[3], v[2]+v[4]), v[5], v[6], image.Pt(v[7], v[8]))
	case "transfer":
		// transfer srclayer sx sy w h function dstlayer dx dy: the
		// functions of guacd's old surfaces; drawn as a copy.
		v, ok := ints(0, 9)
		if !ok {
			return false, bad
		}
		return false, d.copy(v[0], image.Rect(v[1], v[2], v[1]+v[3], v[2]+v[4]), MaskSrc, v[6], image.Pt(v[7], v[8]))
	case "rect":
		v, ok := ints(0, 5)
		if !ok {
			return false, bad
		}
		l, err := d.layer(v[0])
		if err != nil {
			return false, err
		}
		if len(l.path) < 1024 {
			l.path = append(l.path, image.Rect(v[1], v[2], v[1]+v[3], v[2]+v[4]))
		}
	case "cfill":
		// cfill mask layer r g b a
		v, ok := ints(0, 6)
		if !ok {
			return false, bad
		}
		l, err := d.layer(v[1])
		if err != nil {
			return false, err
		}
		path := l.path
		l.path = nil
		c := image.NewUniform(premultiply(v[2], v[3], v[4], v[5]))
		for _, r := range path {
			if err := d.grow(v[1], r); err != nil {
				return false, err
			}
			r = r.Intersect(l.img.Bounds())
			composite(l.img, r, c, image.Point{}, v[0])
			d.changed(v[1], r)
		}
	case "dispose":
		v, ok := ints(0, 1)
		if !ok {
			return false, bad
		}
		if l := d.layers[v[0]]; l != nil && v[0] != 0 {
			d.changed(v[0], l.img.Bounds())
			d.pixels -= l.img.Bounds().Dx() * l.img.Bounds().Dy()
			delete(d.layers, v[0])
		}
	case "move":
		// move layer parent x y z
		v, ok := ints(0, 5)
		if !ok || v[0] <= 0 {
			return false, nil
		}
		l, err := d.layer(v[0])
		if err != nil {
			return false, err
		}
		d.changed(v[0], l.img.Bounds())
		l.parent, l.x, l.y, l.z = v[1], v[2], v[3], v[4]
		d.changed(v[0], l.img.Bounds())
	case "shade":
		v, ok := ints(0, 2)
		if !ok || v[0] <= 0 {
			return false, nil
		}
		l, err := d.layer(v[0])
		if err != nil {
			return false, err
		}
		l.opacity = uint8(min(max(v[1], 0), 255))
		d.changed(v[0], l.img.Bounds())
	case "cursor":
		// cursor x y srclayer sx sy w h
		v, ok := ints(0, 7)
		if !ok {
			return false, bad
		}
		d.HotX, d.HotY = v[0], v[1]
		d.Cursor = nil
		if v[5] > 0 && v[6] > 0 && v[5] <= 256 && v[6] <= 256 {
			if src := d.layers[v[2]]; src != nil {
				c := image.NewRGBA(image.Rect(0, 0, v[5], v[6]))
				draw.Draw(c, c.Bounds(), src.img, image.Pt(v[3], v[4]), draw.Src)
				d.Cursor = c
			}
		}
		d.CursorChanged = true
	}
	return false, nil
}

// image draws the image a stream carried.
func (d *Display) image(s *stream) error {
	raw, err := base64.StdEncoding.DecodeString(string(s.data))
	if err != nil {
		return fmt.Errorf("guacdisplay: image: %w", err)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("guacdisplay: image: %w", err)
	}
	if (format != "png" && format != "jpeg") || cfg.Width > MaxSide || cfg.Height > MaxSide {
		return ErrLimit
	}
	var img image.Image
	if format == "png" {
		img, err = png.Decode(bytes.NewReader(raw))
	} else {
		img, err = jpeg.Decode(bytes.NewReader(raw))
	}
	if err != nil {
		return fmt.Errorf("guacdisplay: image: %w", err)
	}
	r := img.Bounds().Sub(img.Bounds().Min).Add(image.Pt(s.x, s.y))
	if err := d.grow(s.layer, r); err != nil {
		return err
	}
	l := d.layers[s.layer]
	dst := r.Intersect(l.img.Bounds())
	composite(l.img, dst, img, img.Bounds().Min.Add(dst.Min.Sub(r.Min)), s.mask)
	d.changed(s.layer, dst)
	return nil
}

// copy draws src of layer from onto layer to at at.
func (d *Display) copy(from int, src image.Rectangle, mask, to int, at image.Point) error {
	sl, err := d.layer(from)
	if err != nil {
		return err
	}
	src = src.Intersect(sl.img.Bounds())
	if src.Empty() {
		return nil
	}
	r := image.Rectangle{Min: at, Max: at.Add(src.Size())}
	if err := d.grow(to, r); err != nil {
		return err
	}
	dl := d.layers[to]
	sl = d.layers[from]
	dst := r.Intersect(dl.img.Bounds())
	if dst.Empty() {
		return nil
	}
	sp := src.Min.Add(dst.Min.Sub(r.Min))
	var source image.Image = sl.img
	if from == to {
		// Overlapping copies (scrolling): from a copy of the source.
		tmp := image.NewRGBA(image.Rectangle{Min: sp, Max: sp.Add(dst.Size())})
		draw.Draw(tmp, tmp.Bounds(), sl.img, sp, draw.Src)
		source = tmp
	}
	composite(dl.img, dst, source, sp, mask)
	d.changed(to, dst)
	return nil
}

func premultiply(r, g, b, a int) color.RGBA {
	c := func(v int) uint8 { return uint8(min(max(v, 0), 255)) } //nolint:gosec // clamped to 0..255
	al := int(c(a))
	// Each product over 255 stays within 0..255.
	return color.RGBA{R: uint8(int(c(r)) * al / 255), G: uint8(int(c(g)) * al / 255), B: uint8(int(c(b)) * al / 255), A: uint8(al)} //nolint:gosec // within 0..255
}

// composite draws src (from sp) onto r of dst with a Guacamole channel
// mask, as Porter and Duff: result = src·Fa + dst·Fb.
func composite(dst *image.RGBA, r image.Rectangle, src image.Image, sp image.Point, mask int) {
	switch mask {
	case MaskSrc:
		draw.Draw(dst, r, src, sp, draw.Src)
		return
	case MaskOver:
		draw.Draw(dst, r, src, sp, draw.Over)
		return
	}
	for y := r.Min.Y; y < r.Max.Y; y++ {
		for x := r.Min.X; x < r.Max.X; x++ {
			s := color.RGBAModel.Convert(src.At(sp.X+x-r.Min.X, sp.Y+y-r.Min.Y)).(color.RGBA)
			i := dst.PixOffset(x, y)
			da, sa := int(dst.Pix[i+3]), int(s.A)
			fa, fb := 0, 0
			if mask&maskIN != 0 {
				fa += da
			}
			if mask&maskOUT != 0 {
				fa += 255 - da
			}
			if mask&maskRIN != 0 {
				fb += sa
			}
			if mask&maskROUT != 0 {
				fb += 255 - sa
			}
			for k, sv := range [4]uint8{s.R, s.G, s.B, s.A} {
				v := (int(sv)*fa + int(dst.Pix[i+k])*fb + 127) / 255
				dst.Pix[i+k] = uint8(min(v, 255)) //nolint:gosec // clamped to 0..255
			}
		}
	}
}
