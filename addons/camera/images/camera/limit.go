// Token buckets with a memory that does not grow with the number of addresses.
package main

import (
	"hash/maphash"
	"net/netip"
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	seen   time.Time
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

const slots = 4096

// limiter gives each source a share and all of them together a ceiling. A
// source draws on the ceiling only after its own share, so one address cannot
// use it up. Sources fall into a fixed number of slots, placed by a seeded
// hash that a visitor cannot aim at.
type limiter struct {
	mu                           sync.Mutex
	seed                         maphash.Seed
	sources                      [slots]bucket
	total, others                bucket
	first                        float64 // lines of a source that others cannot take from it; 0: none
	sourceBurst, sourcePerSecond float64
	totalBurst, totalPerSecond   float64
}

func newLimiter(sourceBurst, sourcePerSecond, totalBurst, totalPerSecond float64) *limiter {
	return &limiter{seed: maphash.MakeSeed(), sourceBurst: sourceBurst, sourcePerSecond: sourcePerSecond,
		totalBurst: totalBurst, totalPerSecond: totalPerSecond}
}

func (l *limiter) allow(source string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := &l.sources[maphash.String(l.seed, source)%slots]
	if !s.take(now, l.sourceBurst, l.sourcePerSecond) {
		return false
	}
	// Who did little yet is heard beside those who use up what is there for all.
	return l.total.take(now, l.totalBurst, l.totalPerSecond) ||
		s.tokens >= l.sourceBurst-l.first && l.others.take(now, l.totalBurst, l.totalPerSecond)
}

// sourceKey is what a share is counted for. One IPv6 customer holds a whole
// /64, so that is one source.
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

// gate bounds what runs at once, in all and for each source.
type gate struct {
	mu               sync.Mutex
	open             int
	sources          map[string]int
	total, perSource int
}

func newGate(total, perSource int) *gate {
	return &gate{sources: map[string]int{}, total: total, perSource: perSource}
}

func (g *gate) enter(address string) bool {
	key := sourceKey(address)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open >= g.total || g.sources[key] >= g.perSource {
		return false
	}
	g.open++
	g.sources[key]++
	return true
}

// crowded says that an address would have a place if not all were taken.
func (g *gate) crowded(address string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open >= g.total && g.sources[sourceKey(address)] < g.perSource
}

func (g *gate) leave(address string) {
	key := sourceKey(address)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open--
	if g.sources[key]--; g.sources[key] <= 0 {
		delete(g.sources, key)
	}
}

// quiet is how long a connection says nothing before it may lose its place.
const quiet = 5 * time.Second

// places are the connections that are in, to find the one that is quiet longest.
type places struct {
	mu sync.Mutex
	in map[*counted]bool
}

func (p *places) set(c *counted, in bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if in {
		p.in[c] = true
	} else {
		delete(p.in, c)
	}
}

func (p *places) quietest(now time.Time) (found *counted) {
	p.mu.Lock()
	defer p.mu.Unlock()
	oldest := now.Add(-quiet).UnixNano()
	for c := range p.in {
		if last := c.last.Load(); last <= oldest {
			found, oldest = c, last
		}
	}
	return found
}
