// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Lefeuvre IT Systems

package rdpsrv

import (
	"image"
	"image/color"
)

// Fast-path update codes (2.2.9.1.2.1).
const (
	fpBitmap  = 0x1
	fpPtrNull = 0x5
	fpPointer = 0xb
)

const (
	// bitmapBudget bounds the bitmap data of one update.
	bitmapBudget = 15000
	tileWidth    = 64
	// MaxPointer is the largest pointer sent; larger ones are scaled down.
	MaxPointer = 48
)

// fastPath frames one update as a fast-path output PDU.
func fastPath(code byte, data []byte) []byte {
	n := 1 + 2 + len(data) // updateHeader, size, data
	o := w{}
	o.u8(0x00) // FASTPATH_OUTPUT_ACTION_FASTPATH, no encryption
	if 2+n < 0x80 {
		o.n8(2 + n)
	} else {
		total := 3 + n
		o.n8(0x80 | total>>8)
		o.n8(total)
	}
	o.u8(code) // no fragmentation, no compression
	o.n16(len(data))
	o.bytes(data)
	return o.b
}

// WriteBitmaps sends the rectangles rects of img, the client's screen, as
// uncompressed bitmaps. It sends nothing while the session is not active:
// a Refresh follows the activation.
func (c *Conn) WriteBitmaps(img *image.RGBA, rects []image.Rectangle) error {
	if !c.Active() {
		return nil
	}
	width, height := c.Size()
	screen := image.Rect(0, 0, width, height)
	bpp := c.Info.Bpp
	bytesPP := bpp / 8
	if bpp == 24 {
		bytesPP = 3
	}
	rows := max(1, 8192/(tileWidth*bytesPP))
	var (
		pending []byte
		count   int
	)
	flush := func() error {
		if count == 0 {
			return nil
		}
		o := w{}
		o.u16(0x0001) // UPDATETYPE_BITMAP
		o.n16(count)
		o.bytes(pending)
		pending, count = pending[:0], 0
		return c.write(fastPath(fpBitmap, o.b))
	}
	for _, r := range rects {
		r = r.Intersect(screen)
		for y := r.Min.Y; y < r.Max.Y; y += rows {
			for x := r.Min.X; x < r.Max.X; x += tileWidth {
				tile := image.Rect(x, y, min(x+tileWidth, r.Max.X), min(y+rows, r.Max.Y))
				data := encodeTile(img, tile, bpp)
				if len(pending)+18+len(data) > bitmapBudget {
					if err := flush(); err != nil {
						return err
					}
				}
				o := w{b: pending}
				o.n16(tile.Min.X)
				o.n16(tile.Min.Y)
				o.n16(tile.Max.X - 1)
				o.n16(tile.Max.Y - 1)
				o.n16(padWidth(tile.Dx()))
				o.n16(tile.Dy())
				o.n16(bpp)
				o.u16(0) // uncompressed
				o.n16(len(data))
				o.bytes(data)
				pending = o.b
				count++
			}
		}
	}
	return flush()
}

// padWidth rounds a bitmap's width up to 4 pixels: its rows then end on 4
// bytes at every depth, which clients require of uncompressed bitmaps.
func padWidth(n int) int { return (n + 3) &^ 3 }

// encodeTile encodes tile of img, bottom-up rows, at bpp bits per pixel.
// Pixels past the tile's right edge (the padding) are black.
func encodeTile(img *image.RGBA, tile image.Rectangle, bpp int) []byte {
	pw := padWidth(tile.Dx())
	var size int
	switch bpp {
	case 32:
		size = 4
	case 24:
		size = 3
	default:
		size = 2
	}
	out := make([]byte, 0, pw*tile.Dy()*size)
	for y := tile.Max.Y - 1; y >= tile.Min.Y; y-- {
		for x := tile.Min.X; x < tile.Min.X+pw; x++ {
			var r, g, b uint8
			if x < tile.Max.X {
				i := img.PixOffset(x, y)
				r, g, b = img.Pix[i], img.Pix[i+1], img.Pix[i+2]
			}
			switch bpp {
			case 32:
				out = append(out, b, g, r, 0xff)
			case 24:
				out = append(out, b, g, r)
			default: // RGB 5-6-5
				v := uint16(r>>3)<<11 | uint16(g>>2)<<5 | uint16(b>>3)
				out = append(out, byte(v), byte(v>>8)) //nolint:gosec // the two bytes of v
			}
		}
	}
	return out
}

// SetPointer shows the pointer img (straight alpha after conversion),
// with its hot spot at hx, hy; a nil or empty img hides it. The parameter
// is the concrete type: a nil *image.RGBA held in an image.Image is not a
// nil interface, and its Bounds panics.
func (c *Conn) SetPointer(img *image.RGBA, hx, hy int) error {
	if !c.Active() {
		return nil
	}
	if img == nil || img.Bounds().Empty() {
		return c.write(fastPath(fpPtrNull, nil))
	}
	b := img.Bounds()
	wd, ht := b.Dx(), b.Dy()
	scale := 1.0
	if wd > MaxPointer || ht > MaxPointer {
		scale = float64(MaxPointer) / float64(max(wd, ht))
	}
	pw, ph := max(1, int(float64(wd)*scale)), max(1, int(float64(ht)*scale))
	hx, hy = min(int(float64(hx)*scale), pw-1), min(int(float64(hy)*scale), ph-1)
	hx, hy = max(hx, 0), max(hy, 0)
	andStride := (pw + 15) / 16 * 2
	xor := make([]byte, 0, pw*ph*4)
	and := make([]byte, andStride*ph)
	for row := range ph {
		y := ph - 1 - row // bottom-up
		for x := range pw {
			sx := b.Min.X + min(wd-1, int(float64(x)/scale))
			sy := b.Min.Y + min(ht-1, int(float64(y)/scale))
			px := color.NRGBAModel.Convert(img.At(sx, sy)).(color.NRGBA)
			if px.A == 0 {
				xor = append(xor, 0, 0, 0, 0)
				and[row*andStride+x/8] |= 0x80 >> (x % 8)
				continue
			}
			xor = append(xor, px.B, px.G, px.R, px.A)
		}
	}
	o := w{}
	o.u16(32) // xorBpp
	o.u16(0)  // cacheIndex
	o.n16(hx)
	o.n16(hy)
	o.n16(pw)
	o.n16(ph)
	o.n16(len(and))
	o.n16(len(xor))
	o.bytes(xor)
	o.bytes(and)
	o.u8(0)
	return c.write(fastPath(fpPointer, o.b))
}
