// What the device has: a room's temperature and humidity.
package main

import (
	"fmt"
	"math"
	"time"
)

// The names are no shorter than their values, and the list no longer than the
// shortest request for it, so that every reply fits the size of its request.
const resources = "</temp>,</hum>"

type device struct {
	offset float64 // this device's own, from its seed
}

func newDevice(seed uint32) device {
	return device{offset: float64(seed%1000)/1000 - 0.5}
}

// wave is a slow curve over the day and two shorter ones, so that values move
// without jumping and agree for two readers at the same moment.
func (d device) wave(t time.Time, shift float64) float64 {
	s := float64(t.Unix())
	return 0.7*math.Sin(2*math.Pi*s/86400+d.offset*6+shift) +
		0.2*math.Sin(2*math.Pi*s/5400+shift*3+d.offset) +
		0.1*math.Sin(2*math.Pi*s/780+shift*7)
}

func (d device) read(name string, t time.Time) (string, bool) {
	switch name {
	case "temp": // degrees Celsius, one decimal
		return fmt.Sprintf("%.1f", 22.0+d.offset+1.3*d.wave(t, 0)), true
	case "hum": // percent relative humidity, whole
		return fmt.Sprintf("%.0f", 44+4*d.offset+5*d.wave(t, math.Pi)), true
	}
	return "", false
}
