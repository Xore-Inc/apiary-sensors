// Token buckets with a memory that does not grow with the number of addresses.
package main

import (
	"hash/maphash"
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
	total                        bucket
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
	return s.take(now, l.sourceBurst, l.sourcePerSecond) && l.total.take(now, l.totalBurst, l.totalPerSecond)
}
