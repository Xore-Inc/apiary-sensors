package main

import (
	"net/netip"
	"sort"
	"strconv"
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

// rangeKey is the network under which a source is counted when the table of
// sources has no room for it: a /24 or /48, or, when there are too many of
// those as well, a /8 or /12, of which there are only so many.
func rangeKey(address string, narrow bool) string {
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return ""
	}
	ip = ip.Unmap()
	bits := 8
	switch {
	case narrow && ip.Is6():
		bits = 48
	case narrow:
		bits = 24
	case ip.Is6():
		bits = 12
	}
	prefix, _ := ip.Prefix(bits)
	return prefix.String()
}

// Events above these rates are counted and reported as one line each
// interval, so that a flood costs disk by the minute and not by the request.
// Events that carry what the decoy is there for have a second allowance, so
// that cheap requests cannot use up their room.
type rates struct {
	sourceBurst, sourcePerSecond         float64
	totalBurst, totalPerSecond           float64
	workSourceBurst, workSourcePerSecond float64
	workTotalBurst, workTotalPerSecond   float64
	sources                              int // tracked at once
}

func defaultRates() rates {
	return rates{
		sourceBurst: 100, sourcePerSecond: 1, totalBurst: 1000, totalPerSecond: 20,
		workSourceBurst: 30, workSourcePerSecond: 1, workTotalBurst: 300, workTotalPerSecond: 5,
		sources: 1024,
	}
}

const floodInterval = time.Minute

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

// tally is what was counted instead of written.
type tally struct {
	address    string // the last one seen
	suppressed int
	operations map[string]int
}

func (t *tally) add(e event) {
	t.address = e.SrcIP
	t.suppressed++
	if t.operations == nil {
		t.operations = map[string]int{}
	}
	t.operations[kind(e)]++
}

// summary turns the tally into one event and empties it.
func (t *tally) summary(network, reason string) event {
	operations := make([]string, 0, len(t.operations))
	for name, n := range t.operations {
		operations = append(operations, name+"="+strconv.Itoa(n))
	}
	sort.Strings(operations)
	e := event{Event: "flood", SrcIP: t.address, SrcNet: network, Suppressed: t.suppressed, Operations: operations, Reason: reason}
	t.suppressed, t.operations = 0, nil
	return e
}

// kind names an event in a summary. A visitor cannot make up new names.
func kind(e event) string {
	if e.Operation == "" {
		return e.Event
	}
	if _, known := operationNames[uint16(e.OperationID)]; known {
		return e.Operation
	}
	return "other operation"
}

// carriesWork says that the event holds a document, an address to fetch or an
// operation that starts, feeds or cancels a job.
func carriesWork(e event) bool {
	if e.Bytes > 0 || e.DocumentURI != "" {
		return true
	}
	switch e.OperationID {
	case 0x0002, 0x0003, 0x0005, 0x0006, 0x0007, 0x0008:
		return true
	}
	return false
}

type source struct {
	plain, work bucket
	counted     tally
}

type budget struct {
	mu               sync.Mutex
	rates            rates
	now              func() time.Time
	total, workTotal bucket
	sources          map[string]*source
	ranges           map[string]*tally // of sources the table has no room for
}

func newBudget(r rates) *budget {
	return &budget{rates: r, now: time.Now, sources: map[string]*source{}, ranges: map[string]*tally{}}
}

// admit returns the event as it is to be written, or false when it is only
// counted. A source the table has no room for draws on the totals alone.
func (g *budget) admit(e event) (event, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now, r := g.now(), g.rates
	key := sourceKey(e.SrcIP)
	s := g.sources[key]
	if s == nil && len(g.sources) < r.sources {
		s = &source{}
		g.sources[key] = s
	}
	if (s == nil || s.plain.take(now, r.sourceBurst, r.sourcePerSecond)) && g.total.take(now, r.totalBurst, r.totalPerSecond) {
		return e, true
	}
	if carriesWork(e) && (s == nil || s.work.take(now, r.workSourceBurst, r.workSourcePerSecond)) &&
		g.workTotal.take(now, r.workTotalBurst, r.workTotalPerSecond) {
		e.Attributes, e.Shortened = nil, len(e.Attributes) > 0
		return e, true
	}
	if s != nil {
		s.counted.add(e)
		return e, false
	}
	network := rangeKey(e.SrcIP, true)
	if g.ranges[network] == nil && len(g.ranges) >= r.sources {
		network = rangeKey(e.SrcIP, false)
	}
	if g.ranges[network] == nil {
		g.ranges[network] = &tally{}
	}
	g.ranges[network].add(e)
	return e, false
}

// drain returns one summary for every source that lost events since the last
// call, and forgets sources that have been quiet long enough to be full again.
func (g *budget) drain() []event {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	quiet := time.Duration(g.rates.sourceBurst/g.rates.sourcePerSecond) * time.Second
	var out []event
	for key, s := range g.sources {
		if s.counted.suppressed > 0 {
			out = append(out, s.counted.summary("", "events above the rate limit, counted only"))
		} else if now.Sub(s.plain.seen) > quiet {
			delete(g.sources, key)
		}
	}
	for network, t := range g.ranges {
		out = append(out, t.summary(network, "events of more sources than are tracked, counted only"))
	}
	clear(g.ranges)
	return out
}
