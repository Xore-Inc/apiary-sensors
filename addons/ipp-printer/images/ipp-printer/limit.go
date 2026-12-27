package main

import (
	"net/netip"
	"slices"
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

// rangeKey is the network under which an address is counted when the table of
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

// What is written, so that a flood costs disk by the minute and not by the
// request:
//
//   - a print (an event with a document or an address to fetch) of a tracked
//     source is written, up to a number an hour, whatever else is going on;
//     its further prints are named in the source's summary; a network's
//     summary only counts;
//   - every other event has a rate per source and one in all, and a budget of
//     bytes a day;
//   - what is not written is counted and reported in summaries.
type rates struct {
	sourceBurst, sourcePerSecond float64
	totalBurst, totalPerSecond   float64
	prints                       int // of a tracked source, written each hour
	sources                      int // tracked at once
	dailyBytes                   int64
}

func defaultRates() rates {
	return rates{
		sourceBurst: 100, sourcePerSecond: 1, totalBurst: 1000, totalPerSecond: 20,
		prints: 5, sources: 1024, dailyBytes: 2 << 30,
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

// How many of the prints counted in a summary are described, and how many more
// are named by their checksum alone.
const (
	maxDocuments = 10
	maxChecksums = 40
	maxName      = 128
	maxURI       = 300 // of an address as quoted, so that a summary fits a line
)

// isPrint says that the event holds a received document or an address to
// fetch. A job operation without either is an ordinary event, and so is a
// request refused for the length it only declares.
func isPrint(e event) bool {
	return e.SHA256 != "" || e.DocumentURI != ""
}

// tally is what was counted instead of written.
type tally struct {
	address    string // the last one seen
	suppressed int
	operations map[string]int
	documents  []document
	checksums  []string
	printed    []string // the operations of the prints counted
}

// document is the entry of one counted print: its text in the summary, its
// checksum, and whether it names an address to fetch.
type document struct {
	text, checksum string
	fetch          bool
}

// add counts an event; a print is also described when the account is one
// source's. A network's account holds counts alone, so that memory stays
// bounded however many addresses there are.
func (t *tally) add(e event, describe bool) {
	t.address = e.SrcIP
	t.suppressed++
	if t.operations == nil {
		t.operations = map[string]int{}
	}
	t.operations[kind(e)]++
	if !isPrint(e) {
		return
	}
	if !slices.Contains(t.printed, kind(e)) {
		t.printed = append(t.printed, kind(e))
	}
	if !describe {
		return
	}
	d := document{describePrint(e), e.SHA256, e.DocumentURI != ""}
	if len(t.documents) < maxDocuments {
		t.documents = append(t.documents, d)
		return
	}
	// An address to fetch is all there is to its print, so it takes the place
	// of a print without one, which stays named by its checksum.
	if d.fetch {
		for i := maxDocuments - 1; i >= 0; i-- {
			if !t.documents[i].fetch {
				d, t.documents[i] = t.documents[i], d
				break
			}
		}
	}
	if d.checksum != "" && len(t.checksums) < maxChecksums && !slices.Contains(t.checksums, d.checksum) {
		t.checksums = append(t.checksums, d.checksum)
	}
}

// describePrint is one entry of a summary: what was sent, under which name, and
// the address it was to be fetched from.
func describePrint(e event) string {
	text := kind(e)
	if e.SHA256 != "" {
		text += " bytes=" + strconv.FormatInt(e.Bytes, 10) + " sha256=" + e.SHA256
	}
	name := e.JobName
	if name == "" {
		name = e.DocumentName
	}
	if name != "" {
		text += " name=" + strconv.Quote(short(name, maxName))
	}
	if e.DocumentURI != "" {
		text += " uri=" + quotedURI(e.DocumentURI)
	}
	return text
}

// quotedURI quotes an address, so that it cannot pass for further fields of
// its entry. One made to grow when quoted is cut.
func quotedURI(uri string) string {
	q := strconv.Quote(uri)
	for n := min(len(uri), maxURI); len(q) > maxURI; n -= 8 {
		q = strconv.Quote(short(uri, n))
	}
	return q
}

// summary turns the tally into one event and empties it.
func (t *tally) summary(reason string) event {
	operations := make([]string, 0, len(t.operations))
	for name, n := range t.operations {
		operations = append(operations, name+"="+strconv.Itoa(n))
	}
	sort.Strings(operations)
	sort.Strings(t.printed)
	var documents []string
	for _, d := range t.documents {
		documents = append(documents, d.text)
	}
	e := event{
		Event: "flood", SrcIP: t.address, Suppressed: t.suppressed, Operations: operations,
		Documents: documents, Checksums: t.checksums, Printed: t.printed, Reason: reason,
	}
	*t = tally{}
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

// source is the account of one address, or of one network for the addresses
// the table has no room for.
type source struct {
	rate    bucket
	seen    time.Time
	hour    time.Time // when the count of written prints began
	prints  int
	counted tally
}

type budget struct {
	mu       sync.Mutex
	rates    rates
	now      func() time.Time
	total    bucket
	sources  map[string]*source
	networks map[string]*source
	day      string
	spent    int64 // bytes written on that day
	drained  time.Time
}

func newBudget(r rates) *budget {
	return &budget{rates: r, now: time.Now, sources: map[string]*source{}, networks: map[string]*source{}}
}

// account returns the account an address draws on. g.mu is held.
func (g *budget) account(address string) (s *source, tracked bool) {
	key := sourceKey(address)
	if s = g.sources[key]; s != nil {
		return s, true
	}
	if len(g.sources) < g.rates.sources {
		s = &source{}
		g.sources[key] = s
		return s, true
	}
	key = rangeKey(address, true)
	if g.networks[key] == nil && len(g.networks) >= g.rates.sources {
		key = rangeKey(address, false)
	}
	if s = g.networks[key]; s == nil {
		s = &source{}
		g.networks[key] = s
	}
	return s, false
}

// usedUp says whether the day's bytes are gone. g.mu is held.
func (g *budget) usedUp(now time.Time) bool {
	if day := now.UTC().Format(time.DateOnly); day != g.day {
		g.day, g.spent = day, 0
	}
	return g.spent >= g.rates.dailyBytes
}

// spend counts the bytes of a written line and says so once, when with it the
// day's budget is used up.
func (g *budget) spend(n int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.usedUp(g.now()) {
		return false
	}
	g.spent += int64(n)
	return g.spent >= g.rates.dailyBytes
}

// admit returns the event as it is to be written, or false when it is only
// counted.
func (g *budget) admit(e event) (event, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now, r := g.now(), g.rates
	s, tracked := g.account(e.SrcIP)
	s.seen = now
	over := g.usedUp(now)
	if tracked && isPrint(e) {
		if now.Sub(s.hour) >= time.Hour {
			s.hour, s.prints = now, 0
		}
		if s.prints < r.prints {
			s.prints++
			if over { // past the budget a print is written without its attribute list
				e.Attributes, e.Shortened = nil, len(e.Attributes) > 0
			}
			return e, true
		}
	} else if !over && s.rate.take(now, r.sourceBurst, r.sourcePerSecond) && g.total.take(now, r.totalBurst, r.totalPerSecond) {
		return e, true
	}
	s.counted.add(e, tracked)
	return e, false
}

// drain writes one summary for every account that lost events since the last
// one, and forgets those that have been quiet long enough to be full again.
// Past the day's budget the summaries come once an hour; final asks for all.
// The summaries are made and written one at a time, so that there is never a
// second copy of everything that was counted.
func (g *budget) drain(final bool, write func(event)) {
	for _, d := range g.due(final) {
		if e, ok := g.summarise(d); ok {
			write(e)
		}
	}
}

// dueAccount is one account a summary is owed for.
type dueAccount struct {
	key     string
	network bool
	s       *source
}

// due lists the accounts that have counted something, and forgets idle ones.
func (g *budget) due(final bool) []dueAccount {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if !final && g.usedUp(now) && now.Sub(g.drained) < time.Hour {
		return nil
	}
	g.drained = now
	quiet := time.Duration(g.rates.sourceBurst/g.rates.sourcePerSecond) * time.Second
	var out []dueAccount
	list := func(accounts map[string]*source, network bool) {
		for key, s := range accounts {
			switch {
			case s.counted.suppressed > 0:
				out = append(out, dueAccount{key, network, s})
			// A source that printed is kept for its hour, or it would start afresh.
			case now.Sub(s.seen) > quiet && (s.prints == 0 || now.Sub(s.hour) >= time.Hour):
				delete(accounts, key)
			}
		}
	}
	list(g.sources, false)
	list(g.networks, true)
	return out
}

// summarise takes what one account has counted.
func (g *budget) summarise(d dueAccount) (event, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if d.s.counted.suppressed == 0 {
		return event{}, false
	}
	if !d.network {
		return d.s.counted.summary("events above the limits, counted only"), true
	}
	// An address of a network is not "the source" of what it sent.
	e := d.s.counted.summary("events of more sources than are tracked, counted by network")
	e.SrcNet, e.LastSrcIP, e.SrcIP = d.key, e.SrcIP, ""
	return e, true
}
