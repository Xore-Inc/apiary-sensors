package main

import (
	"net/netip"
	"sync"
	"time"
)

// A visitor's share of connections and log lines is counted per source. One
// IPv6 customer holds a whole /64, so that is one source.
func sourceKey(address string) string {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return address
	}
	if ip = ip.Unmap(); ip.Is6() {
		prefix, _ := ip.Prefix(64)
		return prefix.String()
	}
	return ip.String()
}

// Events above these rates are counted and reported as one line each
// interval, so that a flood costs disk by the minute and not by the request.
type rates struct {
	sourceBurst, sourcePerSecond float64
	totalBurst, totalPerSecond   float64
	sources                      int // tracked at once; the rest share one count
}

func defaultRates() rates {
	return rates{sourceBurst: 100, sourcePerSecond: 1, totalBurst: 1000, totalPerSecond: 20, sources: 1024}
}

const floodInterval = time.Minute

type bucket struct {
	tokens     float64
	seen       time.Time
	suppressed int
	address    string // the last one seen under this key
}

func (b *bucket) take(now time.Time, burst, perSecond float64) bool {
	if b.seen.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(burst, b.tokens+now.Sub(b.seen).Seconds()*perSecond)
	}
	b.seen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type budget struct {
	mu      sync.Mutex
	rates   rates
	now     func() time.Time
	total   bucket
	sources map[string]*bucket
	others  int // suppressed from sources beyond the table
}

func newBudget(r rates) *budget {
	return &budget{rates: r, now: time.Now, sources: map[string]*bucket{}}
}

// allow says whether an event from this address is written on its own.
func (g *budget) allow(address string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	key := sourceKey(address)
	b := g.sources[key]
	if b == nil {
		if len(g.sources) >= g.rates.sources {
			g.others++
			return false
		}
		b = &bucket{}
		g.sources[key] = b
	}
	b.address = address
	if b.take(now, g.rates.sourceBurst, g.rates.sourcePerSecond) && g.total.take(now, g.rates.totalBurst, g.rates.totalPerSecond) {
		return true
	}
	b.suppressed++
	return false
}

// drain returns one summary for every source that lost events since the last
// call, and forgets sources that have been quiet long enough to be full again.
func (g *budget) drain() []event {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	quiet := time.Duration(g.rates.sourceBurst/g.rates.sourcePerSecond) * time.Second
	var out []event
	for key, b := range g.sources {
		if b.suppressed > 0 {
			out = append(out, event{Event: "flood", SrcIP: b.address, Suppressed: b.suppressed, Reason: "events above the rate limit, counted only"})
			b.suppressed = 0
		} else if now.Sub(b.seen) > quiet {
			delete(g.sources, key)
		}
	}
	if g.others > 0 {
		out = append(out, event{Event: "flood", Suppressed: g.others, Reason: "events from more sources than are tracked, counted only"})
		g.others = 0
	}
	return out
}
