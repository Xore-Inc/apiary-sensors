// The picture: a loading dock drawn by this program. Nothing in it comes from a
// camera or from anybody's image.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/jpeg"
	"math"
	"math/rand/v2"
	"sync"
	"time"
)

const (
	width, height = 640, 352 // both a multiple of 16, as RFC 2435 type 1 needs
	frameEvery    = 200 * time.Millisecond
	rtpPayload    = 1400
)

// frame is one picture, as a whole JPEG and as the parts RTP carries.
type frame struct {
	jpeg  []byte
	parts [][]byte // RFC 2435 payloads; the last one ends the frame
}

// camera draws a frame when somebody asks for one, and keeps it for everybody
// who asks within the same 200 ms.
type camera struct {
	mu     sync.Mutex
	back   *image.YCbCr
	tick   int64
	latest *frame
}

func newCamera() *camera {
	img := image.NewYCbCr(image.Rect(0, 0, width, height), image.YCbCrSubsampleRatio420)
	for i := range img.Cb {
		img.Cb[i], img.Cr[i] = 126, 130
	}
	for y := range height {
		for x := range width {
			sum := 0.0
			for _, o := range [4][2]float64{{.25, .25}, {.75, .25}, {.25, .75}, {.75, .75}} {
				sum += shade(float64(x)+o[0], float64(y)+o[1])
			}
			// The corners are darker than the middle, as through a cheap lens.
			dx, dy := float64(x-width/2)/width, float64(y-height/2)/width
			v := sum/4*(1-1.1*(dx*dx+dy*dy)) + 5*(grain(x/2, y/2)-.5)
			img.Y[y*img.YStride+x] = uint8(max(0, min(255, v)))
		}
	}
	return &camera{back: img}
}

// grain is a fixed pseudo-random number in [0,1) for a place.
func grain(a, b int) float64 {
	h := uint32(a)*374761393 + uint32(b)*668265263
	h = (h ^ h>>13) * 1274126177
	return float64(h^h>>16) / (1 << 32)
}

// shade is the brightness seen through one point of the picture: a ray from a
// camera 3 m up, looking down an aisle 4.4 m wide between two racks, to a wall
// with a roller door 14 m away.
func shade(px, py float64) float64 {
	const focal, up, side, far = 430.0, 3.0, 2.2, 14.0
	dx, dy := (px-width/2+18)/focal, (py-height*0.3)/focal // per metre of depth
	z, surface := far, 0                                   // the back wall
	if dy > 0 && up/dy < z {
		z, surface = up/dy, 1 // the floor
	}
	if dx != 0 && side/math.Abs(dx) < z {
		z, surface = side/math.Abs(dx), 2 // a rack
	}
	x, y := dx*z, up-dy*z // metres from the middle of the aisle and above the floor
	var v float64
	switch surface {
	case 0:
		v = 92 + 6*grain(int(x*8), int(y*8))
		if math.Abs(x-.2) < 1.5 && y < 3.1 {
			v = 58 - 14*math.Floor(2*math.Abs(math.Mod(y*7, 1)-.5)+.35) // the door's slats
		}
		if y > 4.2 {
			v *= 0.7
		}
	case 1:
		v = 98 + 9*grain(int(x*14), int(z*14)) + 14*grain(int(x*1.7+40), int(z*1.3))
		if a := math.Abs(math.Abs(x) - 1.55); a < .05 {
			v = 165 + 30*grain(int(z*20), int(x*40)) // painted lines, worn
		}
	case 2:
		bay, level := int(z/1.3), int(y/1.25)
		inBay, inLevel := math.Mod(z, 1.3), math.Mod(y, 1.25)
		k := bay*31 + level*7 + 3*int(x+3)
		switch {
		case y > 4.6:
			v = 70
		case inBay < .09:
			v = 138 // upright
		case inLevel < .1:
			v = 125 // beam
		case inLevel < .35+.75*grain(k, 1) && inBay > .12+.18*grain(k, 2) && grain(k, 3) > .15:
			v = 82 + 72*grain(k, 4) + 6*grain(int(z*30), int(y*30)) // a carton
			if math.Abs(inBay-.7) < .03 {
				v += 25 // tape
			}
		default:
			v = 34 + 8*grain(int(z*3), int(y*3)) // the dark behind
		}
	}
	// Two lamps over the aisle, and less light the farther away.
	lamps := 1 / (1 + (z-4)*(z-4)/5) + 1/(1+(z-11)*(z-11)/4)
	return v * (0.62 + 0.42*lamps) * (1 - 0.012*z)
}

var glyphs = map[byte][7]byte{
	'0': {14, 17, 19, 21, 25, 17, 14}, '1': {4, 12, 4, 4, 4, 4, 14}, '2': {14, 17, 1, 2, 4, 8, 31},
	'3': {30, 1, 1, 14, 1, 1, 30}, '4': {2, 6, 10, 18, 31, 2, 2}, '5': {31, 16, 30, 1, 1, 17, 14},
	'6': {6, 8, 16, 30, 17, 17, 14}, '7': {31, 1, 2, 4, 8, 8, 8}, '8': {14, 17, 17, 14, 17, 17, 14},
	'9': {14, 17, 17, 15, 1, 2, 12}, '-': {0, 0, 0, 31, 0, 0, 0}, ':': {0, 4, 0, 0, 0, 4, 0},
	'C': {14, 17, 16, 16, 16, 17, 14}, 'A': {14, 17, 17, 31, 17, 17, 17}, 'M': {17, 27, 21, 21, 17, 17, 17},
}

func text(img *image.YCbCr, x, y int, s string) {
	for _, c := range []byte(s) {
		for row, bits := range glyphs[c] {
			for col := range 5 {
				if bits&(16>>col) != 0 {
					for dy := range 2 {
						for dx := range 2 {
							img.Y[(y+2*row+dy)*img.YStride+x+2*col+dx] = 235
						}
					}
				}
			}
		}
		x += 12
	}
}

func (c *camera) frame(now time.Time) (*frame, error) {
	tick := now.UnixNano() / int64(frameEvery)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.latest != nil && tick == c.tick {
		return c.latest, nil
	}
	img := *c.back
	img.Y = append([]byte(nil), c.back.Y...)
	// Light that slowly changes, and the noise of a small sensor.
	light := 4 * math.Sin(float64(now.Unix()%600)/600*2*math.Pi)
	noise := rand.Uint64()
	for i := range img.Y {
		if i%16 == 0 {
			noise = rand.Uint64()
		}
		img.Y[i] = uint8(max(0, min(255, int(img.Y[i])+int(light)+int(noise>>(i%16*4)&3)-1)))
	}
	text(&img, 12, 10, now.Format("2006-01-02 15:04:05"))
	text(&img, width-92, height-24, "CAM 02")
	var b bytes.Buffer
	if err := jpeg.Encode(&b, &img, &jpeg.Options{Quality: 55}); err != nil {
		return nil, err
	}
	parts, err := split(b.Bytes())
	if err != nil {
		return nil, err
	}
	c.latest, c.tick = &frame{b.Bytes(), parts}, tick
	return c.latest, nil
}

// split turns a baseline JPEG of the standard Huffman tables, as Go writes it,
// into RFC 2435 payloads: the quantisation tables travel in the first one, the
// scan data in all of them.
func split(j []byte) ([][]byte, error) {
	var tables, scan []byte
	for i := 2; i+4 <= len(j); {
		marker, n := j[i+1], int(binary.BigEndian.Uint16(j[i+2:]))
		if j[i] != 0xff || n < 2 || i+2+n > len(j) {
			break
		}
		segment := j[i+4 : i+2+n]
		if marker == 0xdb {
			for ; len(segment) >= 65; segment = segment[65:] {
				tables = append(tables, segment[1:65]...)
			}
		}
		if marker == 0xda {
			scan = bytes.TrimSuffix(j[i+2+n:], []byte{0xff, 0xd9})
			break
		}
		i += 2 + n
	}
	if len(tables) != 128 || len(scan) == 0 {
		return nil, errors.New("picture: unexpected JPEG layout")
	}
	var parts [][]byte
	for offset := 0; offset < len(scan); {
		p := []byte{0, byte(offset >> 16), byte(offset >> 8), byte(offset), 1, 255, width / 8, height / 8}
		if offset == 0 {
			p = append(p, 0, 0, 0, 128)
			p = append(p, tables...)
		}
		n := min(len(scan)-offset, rtpPayload-len(p))
		p = append(p, scan[offset:offset+n]...)
		parts, offset = append(parts, p), offset+n
	}
	return parts, nil
}
