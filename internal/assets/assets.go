// Package assets renders icons and alarm sounds at runtime so that the
// program does not depend on any external resource files.
package assets

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
)

// Palette for the status icons.
var (
	ColorOK    = color.RGBA{0x1f, 0xa8, 0x5a, 0xff}
	ColorWarn  = color.RGBA{0xe8, 0xa3, 0x17, 0xff}
	ColorError = color.RGBA{0xd9, 0x30, 0x30, 0xff}
	ColorIdle  = color.RGBA{0x80, 0x88, 0x90, 0xff}
)

// Style describes the colours of the radar icon.
type Style struct {
	Accent color.RGBA // grid, sweep and blips
	Rim    color.RGBA // outer ring
	Face   color.RGBA // radar screen
}

var (
	navyRim  = color.RGBA{0x14, 0x2a, 0x5c, 0xff}
	navyFace = color.RGBA{0x0a, 0x22, 0x4a, 0xff}

	// StyleApp is the Zentrix CSL application icon (mint radar on navy).
	StyleApp = Style{Accent: color.RGBA{0x2e, 0xe8, 0xa5, 0xff}, Rim: navyRim, Face: navyFace}
	// StyleAgent is the agent icon (sky-blue radar on navy).
	StyleAgent = Style{Accent: color.RGBA{0x3d, 0xc2, 0xff, 0xff}, Rim: navyRim, Face: navyFace}
)

// StatusStyle is the tray variant: the outer ring and the radar take the
// status colour, so the state is recognisable even at 16x16.
func StatusStyle(c color.RGBA) Style {
	return Style{Accent: lighten(c, 0.25), Rim: c, Face: navyFace}
}

func lighten(c color.RGBA, k float64) color.RGBA {
	f := func(v uint8) uint8 { return uint8(float64(v) + (255-float64(v))*k) }
	return color.RGBA{f(c.R), f(c.G), f(c.B), 0xff}
}

type rgb struct{ r, g, b float64 }

func fromC(c color.RGBA) rgb { return rgb{float64(c.R), float64(c.G), float64(c.B)} }

func (a rgb) mix(b rgb, t float64) rgb {
	if t <= 0 {
		return a
	}
	if t > 1 {
		t = 1
	}
	return rgb{a.r + (b.r-a.r)*t, a.g + (b.g-a.g)*t, a.b + (b.b-a.b)*t}
}

func (a rgb) scale(k float64) rgb { return rgb{a.r * k, a.g * k, a.b * k} }

// radar geometry (unit coordinates, centre 0.5/0.5)
const (
	rOuter = 0.47 // icon edge
	rFace  = 0.40 // screen radius
	rBezel = 0.415
)

type blip struct{ x, y float64 }

var blips = []blip{{0.303, 0.311}, {0.75, 0.594}, {0.404, 0.75}}

type layout struct {
	rings  []float64
	cross  bool
	lw     float64 // grid line width
	ew     float64 // sweep edge width
	dot    float64 // blip radius
	blips  []blip
	rFace  float64
	rBezel float64
}

func layoutFor(size int) layout {
	px := 1 / float64(size)
	switch {
	case size <= 16:
		return layout{rings: []float64{0.21}, lw: 1.1 * px, ew: 1.6 * px, dot: 1.5 * px,
			blips: []blip{{0.30, 0.66}}, rFace: 0.34, rBezel: 0.34}
	case size <= 24:
		return layout{rings: []float64{0.24}, cross: true, lw: 1.0 * px, ew: 1.6 * px, dot: 1.7 * px,
			blips: []blip{{0.29, 0.33}, {0.71, 0.63}}, rFace: 0.36, rBezel: 0.36}
	case size <= 48:
		return layout{rings: []float64{0.27, 0.14}, cross: true, lw: 1.0 * px, ew: 1.7 * px, dot: 0.04,
			blips: blips, rFace: 0.385, rBezel: 0.395}
	}
	return layout{rings: []float64{0.37, 0.28, 0.185, 0.092}, cross: true, lw: 0.0085, ew: 0.016, dot: 0.026,
		blips: blips, rFace: rFace, rBezel: rBezel}
}

const (
	sweepEdge  = math.Pi / 4        // leading edge (up-right)
	sweepTrail = math.Pi * 65 / 180 // fading tail behind the edge
)

// sample returns colour and coverage (0/1) of one sub-pixel.
func sample(px, py float64, st Style, L layout) (rgb, bool) {
	dx, dy := px-0.5, py-0.5
	r := math.Hypot(dx, dy)
	if r > rOuter {
		return rgb{}, false
	}
	acc := fromC(st.Accent)
	if r > L.rBezel {
		// outer ring with a soft top highlight
		c := fromC(st.Rim).scale(1.08 - 0.25*py)
		return c, true
	}
	if r > L.rFace {
		return fromC(st.Face).scale(0.55), true
	}
	c := fromC(st.Face).scale(1.12 - 0.3*r/L.rFace)
	// sweep tail
	ang := math.Atan2(-dy, dx)
	d := ang - sweepEdge
	if d < 0 {
		d += 2 * math.Pi
	}
	if d < sweepTrail {
		t := 1 - d/sweepTrail
		c = c.mix(acc, 0.78*t*t)
	}
	// grid
	grid := 0.0
	for _, rr := range L.rings {
		if math.Abs(r-rr) <= L.lw/2 {
			grid = 1
		}
	}
	if L.cross && (math.Abs(dx) <= L.lw/2 || math.Abs(dy) <= L.lw/2) {
		grid = 1
	}
	if grid > 0 {
		c = c.mix(acc, 0.72)
	}
	// leading edge of the sweep
	ex, ey := math.Cos(sweepEdge), -math.Sin(sweepEdge)
	if t := dx*ex + dy*ey; t >= 0 && math.Abs(dx*ey-dy*ex) <= L.ew/2 {
		c = c.mix(fromC(lighten(st.Accent, 0.35)), 1)
	}
	// blips with glow
	for _, b := range L.blips {
		bd := math.Hypot(px-b.x, py-b.y)
		if bd <= L.dot {
			c = fromC(lighten(st.Accent, 0.2))
		} else if g := L.dot * 2.2; bd < g {
			k := 1 - (bd-L.dot)/(g-L.dot)
			c = c.mix(acc, 0.45*k*k)
		}
	}
	return c, true
}

// Render draws the radar icon.
func Render(size int, st Style) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	ss := 4
	if size <= 48 {
		ss = 8
	}
	L := layoutFor(size)
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var sum rgb
			cov := 0
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := (float64(x) + (float64(sx)+0.5)/float64(ss)) / float64(size)
					py := (float64(y) + (float64(sy)+0.5)/float64(ss)) / float64(size)
					c, ok := sample(px, py, st, L)
					if ok {
						sum.r += c.r
						sum.g += c.g
						sum.b += c.b
						cov++
					}
				}
			}
			if cov == 0 {
				continue
			}
			a := float64(cov) / float64(ss*ss)
			k := a / float64(cov) // premultiplied
			cl := func(v float64) uint8 { return uint8(math.Max(0, math.Min(255, v*k))) }
			img.SetRGBA(x, y, color.RGBA{cl(sum.r), cl(sum.g), cl(sum.b), uint8(255*a + 0.5)})
		}
	}
	return img
}

// dib encodes an image as a 32-bit DIB suitable for ICO files / CreateIconFromResourceEx.
func dib(img *image.RGBA) []byte {
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	var buf bytes.Buffer
	hdr := struct {
		Size          uint32
		Width, Height int32
		Planes, Bits  uint16
		Compression   uint32
		ImageSize     uint32
		XPPM, YPPM    int32
		ClrUsed       uint32
		ClrImportant  uint32
	}{40, int32(w), int32(h * 2), 1, 32, 0, 0, 0, 0, 0, 0}
	binary.Write(&buf, binary.LittleEndian, hdr)
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.RGBAAt(x, y)
			// un-premultiply
			r, g, b := c.R, c.G, c.B
			if c.A > 0 && c.A < 255 {
				r = uint8(math.Min(255, float64(c.R)*255/float64(c.A)))
				g = uint8(math.Min(255, float64(c.G)*255/float64(c.A)))
				b = uint8(math.Min(255, float64(c.B)*255/float64(c.A)))
			}
			buf.Write([]byte{b, g, r, c.A})
		}
	}
	maskRow := ((w + 31) / 32) * 4
	buf.Write(make([]byte, maskRow*h))
	return buf.Bytes()
}

// ICO builds a multi-resolution .ico file. Sizes >= 256 are stored as PNG.
func ICO(st Style, sizes ...int) []byte {
	type entry struct {
		size int
		data []byte
	}
	var entries []entry
	for _, s := range sizes {
		img := Render(s, st)
		var d []byte
		if s >= 256 {
			var pb bytes.Buffer
			png.Encode(&pb, img)
			d = pb.Bytes()
		} else {
			d = dib(img)
		}
		entries = append(entries, entry{s, d})
	}
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, []uint16{0, 1, uint16(len(entries))})
	off := 6 + 16*len(entries)
	for _, e := range entries {
		dim := byte(e.size)
		if e.size >= 256 {
			dim = 0
		}
		buf.Write([]byte{dim, dim, 0, 0})
		binary.Write(&buf, binary.LittleEndian, []uint16{1, 32})
		binary.Write(&buf, binary.LittleEndian, []uint32{uint32(len(e.data)), uint32(off)})
		off += len(e.data)
	}
	for _, e := range entries {
		buf.Write(e.data)
	}
	return buf.Bytes()
}

// PNG renders the icon as PNG (used as favicon of the web UI).
func PNG(size int, st Style) []byte {
	var b bytes.Buffer
	png.Encode(&b, Render(size, st))
	return b.Bytes()
}

// TrayIcon returns an ICO for the given status colour with all common
// small-icon sizes (100%..200% DPI); the tray picks the matching one.
func TrayIcon(c color.RGBA) []byte { return ICO(StatusStyle(c), 16, 20, 24, 32) }

// ---------------------------------------------------------------- sounds

type tone struct {
	freq float64
	ms   int
}

func wav(tones []tone, volume float64) []byte {
	const rate = 22050
	var pcm []int16
	for _, t := range tones {
		n := rate * t.ms / 1000
		fade := rate * 8 / 1000
		for i := 0; i < n; i++ {
			env := 1.0
			if i < fade {
				env = float64(i) / float64(fade)
			} else if n-i < fade {
				env = float64(n-i) / float64(fade)
			}
			v := 0.0
			if t.freq > 0 {
				ph := 2 * math.Pi * t.freq * float64(i) / rate
				v = math.Sin(ph) + 0.25*math.Sin(3*ph) // a bit "harder" timbre
			}
			pcm = append(pcm, int16(v*env*volume*26000))
		}
	}
	var b bytes.Buffer
	dataLen := uint32(len(pcm) * 2)
	b.WriteString("RIFF")
	binary.Write(&b, binary.LittleEndian, 36+dataLen)
	b.WriteString("WAVEfmt ")
	binary.Write(&b, binary.LittleEndian, []uint32{16})
	binary.Write(&b, binary.LittleEndian, []uint16{1, 1})
	binary.Write(&b, binary.LittleEndian, []uint32{rate, rate * 2})
	binary.Write(&b, binary.LittleEndian, []uint16{2, 16})
	b.WriteString("data")
	binary.Write(&b, binary.LittleEndian, dataLen)
	binary.Write(&b, binary.LittleEndian, pcm)
	return b.Bytes()
}

// AlarmSound is a loud two-tone siren (~2 s) for failures.
func AlarmSound() []byte {
	var t []tone
	for i := 0; i < 4; i++ {
		t = append(t, tone{1046, 220}, tone{784, 220}, tone{0, 60})
	}
	return wav(t, 0.9)
}

// WarningSound is a short double beep for warnings.
func WarningSound() []byte {
	return wav([]tone{{880, 150}, {0, 80}, {880, 150}}, 0.7)
}

// RecoverySound is a pleasant rising chime for recovered hosts.
func RecoverySound() []byte {
	return wav([]tone{{523, 120}, {659, 120}, {784, 220}}, 0.6)
}

// CallSound is a doorbell-like «динь-дон» for «позвать администратора»
// requests: its own tone, unmistakable against the siren (alarm), the double
// beep (warning) and the rising chime (recovery).
func CallSound() []byte {
	return wav([]tone{{988, 220}, {0, 100}, {659, 380}}, 0.8)
}
