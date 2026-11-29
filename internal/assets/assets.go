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
	ColorBrand = color.RGBA{0x1f, 0x7a, 0xe0, 0xff}
	ColorOK    = color.RGBA{0x1f, 0xa8, 0x5a, 0xff}
	ColorWarn  = color.RGBA{0xe8, 0xa3, 0x17, 0xff}
	ColorError = color.RGBA{0xd9, 0x30, 0x30, 0xff}
	ColorIdle  = color.RGBA{0x80, 0x88, 0x90, 0xff}
)

// pulse line (heartbeat) in unit coordinates
var pulse = [][2]float64{{0.16, 0.55}, {0.34, 0.55}, {0.42, 0.33}, {0.53, 0.75}, {0.62, 0.45}, {0.68, 0.55}, {0.84, 0.55}}

func distSeg(px, py, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	t := ((px-ax)*dx + (py-ay)*dy) / (dx*dx + dy*dy)
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	cx, cy := ax+t*dx, ay+t*dy
	return math.Hypot(px-cx, py-cy)
}

// Render draws the application icon (circle with a heartbeat line).
func Render(size int, c color.RGBA) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	const ss = 4
	lw := 0.065
	if size <= 16 {
		lw = 0.095
	} else if size <= 32 {
		lw = 0.08
	}
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var bgCov, lineCov, shade float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := (float64(x) + (float64(sx)+0.5)/ss) / float64(size)
					py := (float64(y) + (float64(sy)+0.5)/ss) / float64(size)
					r := math.Hypot(px-0.5, py-0.5)
					if r <= 0.47 {
						bgCov++
						shade += 1 - py*0.35
						for i := 0; i+1 < len(pulse); i++ {
							if distSeg(px, py, pulse[i][0], pulse[i][1], pulse[i+1][0], pulse[i+1][1]) <= lw/2 {
								lineCov++
								break
							}
						}
					}
				}
			}
			n := float64(ss * ss)
			if bgCov == 0 {
				continue
			}
			k := shade / bgCov
			br := float64(c.R)*k + 255*(1-k)*0.15
			bg := float64(c.G)*k + 255*(1-k)*0.15
			bb := float64(c.B)*k + 255*(1-k)*0.15
			l := lineCov / bgCov
			rr := br*(1-l) + 255*l
			gg := bg*(1-l) + 255*l
			b2 := bb*(1-l) + 255*l
			a := bgCov / n
			// premultiplied alpha for image.RGBA
			img.SetRGBA(x, y, color.RGBA{uint8(rr * a), uint8(gg * a), uint8(b2 * a), uint8(255 * a)})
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
func ICO(c color.RGBA, sizes ...int) []byte {
	type entry struct {
		size int
		data []byte
	}
	var entries []entry
	for _, s := range sizes {
		img := Render(s, c)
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
func PNG(size int, c color.RGBA) []byte {
	var b bytes.Buffer
	png.Encode(&b, Render(size, c))
	return b.Bytes()
}

// TrayIcon returns a small ICO for the given status color.
func TrayIcon(c color.RGBA) []byte { return ICO(c, 32) }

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
