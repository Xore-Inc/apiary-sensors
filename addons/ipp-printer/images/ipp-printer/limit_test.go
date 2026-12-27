package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":          "203.0.113.9",
		"::ffff:203.0.113.9":   "203.0.113.9",
		"2001:db8:1:2::1":      "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::2": "2001:db8:1:2::/64",
		"not an address":       "not an address",
	} {
		if got := sourceKey(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// fakeClock gives a budget a time the test moves.
func fakeClock(r rates) (*budget, *time.Time) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := newBudget(r)
	g.now = func() time.Time { return now }
	return g, &now
}

func query(address string) event {
	return event{Event: "ipp_request", SrcIP: address, Operation: "Get-Printer-Attributes", OperationID: 0x000b}
}

func printOf(address string, n int) event {
	return event{
		Event: "ipp_request", SrcIP: address, Operation: "Print-Job", OperationID: 0x0002, Bytes: 9,
		SHA256: fmt.Sprintf("sum%d", n), JobName: fmt.Sprintf("job %d", n), Attributes: []string{"job-name=x"},
	}
}

func drained(g *budget, final bool) (out []event) {
	g.drain(final, func(e event) { out = append(out, e) })
	return out
}

// named says whether a print is in the summaries with its checksum.
func named(summaries []event, checksum string) bool {
	for _, e := range summaries {
		if slices.Contains(e.Checksums, checksum) {
			return true
		}
		for _, d := range e.Documents {
			if strings.Contains(d, "sha256="+checksum+" ") {
				return true
			}
		}
	}
	return false
}

func TestFloodIsCountedNotWritten(t *testing.T) {
	g, now := fakeClock(rates{sourceBurst: 3, sourcePerSecond: 1, totalBurst: 5, totalPerSecond: 1, sources: 2, dailyBytes: 1 << 20})
	written := func(address string, n int) (count int) {
		for range n {
			if _, ok := g.admit(event{Event: "connect", SrcIP: address}); ok {
				count++
			}
		}
		return count
	}
	// One /64 shares a budget, whatever address it uses.
	if got := written("2001:db8::1", 2) + written("2001:db8::2", 10); got != 3 {
		t.Fatalf("one source wrote %d", got)
	}
	if got := written("203.0.113.5", 10); got != 2 {
		t.Fatalf("the total left %d", got)
	}
	if got := written("203.0.113.6", 4); got != 0 {
		t.Fatalf("an untracked source wrote %d", got)
	}
	total, networks := 0, 0
	for _, e := range drained(g, false) {
		if e.Event != "flood" {
			t.Fatalf("event %q", e.Event)
		}
		total += e.Suppressed
		if e.SrcNet != "" {
			networks++
			if e.SrcNet != "203.0.113.0/24" || e.LastSrcIP != "203.0.113.6" || e.SrcIP != "" {
				t.Fatalf("network summary %+v", e)
			}
		}
	}
	if total != 9+8+4 || networks != 1 {
		t.Fatalf("counted %d in %d networks", total, networks)
	}
	*now = now.Add(time.Hour)
	if len(drained(g, false)) != 0 || len(g.sources) != 0 || len(g.networks) != 0 {
		t.Fatalf("quiet sources are kept: %d, %d", len(g.sources), len(g.networks))
	}
	if got := written("203.0.113.6", 4); got != 3 {
		t.Fatalf("after quiet: %d", got)
	}
}

// Cheap requests, job operations without a document among them, leave a
// source's prints alone.
func TestCheapRequestsDoNotHideAPrint(t *testing.T) {
	g, _ := fakeClock(defaultRates())
	cancel := event{Event: "ipp_request", SrcIP: "203.0.113.5", Operation: "Cancel-Job", OperationID: 0x0008}
	declared := event{Event: "rejected", SrcIP: "203.0.113.5", Bytes: 1 << 40}
	for range 110 {
		g.admit(query("203.0.113.5"))
	}
	for range 40 {
		g.admit(cancel)
		g.admit(declared)
	}
	written, ok := g.admit(printOf("203.0.113.5", 1))
	if !ok || written.SHA256 != "sum1" || written.Attributes == nil {
		t.Fatalf("the print was not written: %v %+v", ok, written)
	}
}

// A source's prints are written a few times an hour; the further ones are
// described in its summary.
func TestPrintsAnHour(t *testing.T) {
	g, now := fakeClock(defaultRates())
	count := 0
	for n := range 70 {
		if _, ok := g.admit(printOf("203.0.113.5", n)); ok {
			count++
		}
	}
	fetch := query("203.0.113.5")
	fetch.DocumentURI = "http://192.0.2.9/x"
	g.admit(fetch)
	out := drained(g, false)
	if count != 5 || len(out) != 1 {
		t.Fatalf("%d written, %d summaries", count, len(out))
	}
	e := out[0]
	if e.Suppressed != 66 || len(e.Documents) != maxDocuments || len(e.Checksums) != maxChecksums ||
		e.Documents[0] != `Print-Job bytes=9 sha256=sum5 name="job 5"` ||
		strings.Join(e.Printed, " ") != "Get-Printer-Attributes Print-Job" ||
		strings.Join(e.Operations, " ") != "Get-Printer-Attributes=1 Print-Job=65" {
		t.Fatalf("summary %+v", e)
	}
	// Going quiet for a while does not start the count afresh; an hour does.
	*now = now.Add(10 * time.Minute)
	drained(g, false)
	if _, ok := g.admit(printOf("203.0.113.5", 100)); ok {
		t.Fatal("written again within the hour")
	}
	*now = now.Add(time.Hour)
	if _, ok := g.admit(printOf("203.0.113.5", 101)); !ok {
		t.Fatal("not written after the hour")
	}
}

// However many others print, spread over the second, every print of a visitor
// is written or named with its checksum.
func TestOtherSourcesDoNotHideAPrint(t *testing.T) {
	g, now := fakeClock(defaultRates())
	n := 0
	flood := func(seconds int) {
		for range seconds * 100 {
			*now = now.Add(10 * time.Millisecond)
			g.admit(printOf(fmt.Sprintf("198.51.100.%d", n%100), 0))
			g.admit(query(fmt.Sprintf("198.51.100.%d", n%100)))
			n++
		}
	}
	flood(40)
	drained(g, false)
	written := map[string]bool{}
	for i := 1; i <= 20; i++ {
		flood(1)
		if e, ok := g.admit(printOf("203.0.113.5", i)); ok {
			written[e.SHA256] = true
		}
	}
	summaries := drained(g, false)
	for i := 1; i <= 20; i++ {
		if sum := fmt.Sprintf("sum%d", i); !written[sum] && !named(summaries, sum) {
			t.Errorf("print %d left no checksum", i)
		}
	}
	if len(written) != 5 {
		t.Fatalf("%d written", len(written))
	}
}

// Past the day's bytes a new visitor's print is still written, other events are
// counted, and summaries come once an hour.
func TestDailyBudget(t *testing.T) {
	r := defaultRates()
	r.dailyBytes = 1000
	g, now := fakeClock(r)
	if g.spend(999) || !g.spend(1) || g.spend(500) {
		t.Fatal("the budget is used up exactly once")
	}
	if _, ok := g.admit(query("198.51.100.1")); ok {
		t.Fatal("an ordinary event was written past the budget")
	}
	written, ok := g.admit(printOf("203.0.113.5", 1))
	if !ok || written.Attributes != nil || !written.Shortened || written.SHA256 != "sum1" {
		t.Fatalf("the print: %v %+v", ok, written)
	}
	if len(drained(g, false)) != 1 {
		t.Fatal("the first summary")
	}
	g.admit(query("198.51.100.1"))
	*now = now.Add(30 * time.Minute)
	if len(drained(g, false)) != 0 {
		t.Fatal("a summary within the hour")
	}
	if len(drained(g, true)) != 1 {
		t.Fatal("a stop writes what is pending")
	}
	*now = now.Add(24 * time.Hour)
	if _, ok := g.admit(query("198.51.100.1")); !ok {
		t.Fatal("the next day has its own budget")
	}
}

func TestLoggerSaysOnceThatTheBudgetIsUsedUp(t *testing.T) {
	var out strings.Builder
	l := newLogger("", 0)
	r := defaultRates()
	r.dailyBytes = 600
	l.out, l.budget = &out, newBudget(r)
	for n := range 20 {
		l.emit(query(fmt.Sprintf("198.51.100.%d", n)))
	}
	l.flush(true)
	if n := strings.Count(out.String(), "daily log budget used up"); n != 1 {
		t.Fatalf("said %d times", n)
	}
}

// A full table of sources must not mean silence.
func TestFullTableStillRecords(t *testing.T) {
	g, now := fakeClock(defaultRates())
	for n := range 1024 {
		g.admit(event{Event: "connect", SrcIP: fmt.Sprintf("2001:db8:%x::1", n)})
	}
	*now = now.Add(time.Minute)
	written := 0
	for range 2000 {
		if _, ok := g.admit(query("203.0.113.5")); ok {
			written++
		}
	}
	if written != 100 {
		t.Fatalf("an untracked address wrote %d, not its network's share", written)
	}
	out := drained(g, false)
	for _, e := range out {
		if e.SrcNet == "203.0.113.0/24" && e.LastSrcIP == "203.0.113.5" && e.Suppressed == 1900 {
			return
		}
	}
	t.Fatalf("no summary of the network: %+v", out)
}

// However many networks there are, what is kept stays bounded.
func TestNetworksStayBounded(t *testing.T) {
	g, _ := fakeClock(rates{sources: 4})
	for n := range 3000 {
		g.admit(event{Event: "connect", SrcIP: fmt.Sprintf("10.%d.%d.1", n/250, n%250)})
	}
	if len(g.sources) != 4 || len(g.networks) > 4+1 {
		t.Fatalf("%d sources, %d networks", len(g.sources), len(g.networks))
	}
}

func TestLogFolderStaysBounded(t *testing.T) {
	dir := t.TempDir()
	l := newLogger(filepath.Join(dir, "ipp.json"), 1000)
	l.out, l.keep = io.Discard, 3
	l.budget = newBudget(rates{sourceBurst: 1e6, sourcePerSecond: 1, totalBurst: 1e6, totalPerSecond: 1, sources: 4, dailyBytes: 1 << 30})
	for range 400 {
		l.emit(event{Event: "connect", SrcIP: "203.0.113.5"})
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 4 {
		t.Fatalf("%d files", len(files))
	}
}

func TestPrunedOldestFirst(t *testing.T) {
	a, b := asideOrder("ipp.json.20260101-000000"), asideOrder("ipp.json.20260101-000000.2")
	c, d := asideOrder("ipp.json.20260101-000000.10"), asideOrder("ipp.json.20260101-000001")
	if !(a < b && b < c && c < d) {
		t.Fatal(a, b, c, d)
	}
}

func TestJobNumbersGoOnAfterARestart(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first := newPrinter(7)
	first.keepJobNumbers(root)
	var last int
	for range 45 {
		last = first.addJob("203.0.113.5", "", "", false, 0).id
	}
	second := newPrinter(123456)
	second.keepJobNumbers(root)
	if next := second.addJob("203.0.113.5", "", "", false, 0).id; next <= last || next > last+reserveJobs+1 {
		t.Fatalf("after %d comes %d", last, next)
	}
}

func TestQueueAndDuration(t *testing.T) {
	p := newPrinter(7)
	p.addJob("203.0.113.5", "", "", false, 0)
	large := p.addJob("203.0.113.5", "", "", false, 4<<20)
	if large.duration() <= printTime || large.duration() > 3*time.Minute {
		t.Fatalf("duration %s", large.duration())
	}
	queued := func(source string) int {
		for _, a := range p.attributes("ipp://192.0.2.1:631", source) {
			if a.name == "queued-job-count" {
				n, _ := a.values[0].integer()
				return n
			}
		}
		return -1
	}
	if queued("203.0.113.5") != 2 || queued("198.51.100.1") != 0 {
		t.Fatalf("queued %d and %d", queued("203.0.113.5"), queued("198.51.100.1"))
	}
}

func TestLineIsBounded(t *testing.T) {
	e := event{Event: "ipp_request", SrcIP: "203.0.113.5", Bytes: 9}
	for range maxLoggedAttributes {
		e.Attributes = append(e.Attributes, strings.Repeat(`<"`, maxLoggedValue/2))
	}
	line := encode(e)
	if len(line) > maxLine || !strings.Contains(string(line), `"attributes_shortened":true`) || !strings.Contains(string(line), `<\"<`) {
		t.Fatalf("%d bytes", len(line))
	}
}

// The longest summary still fits into one line.
func TestLongestSummaryFitsALine(t *testing.T) {
	var counted tally
	for n := range 100 {
		e := printOf("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", n)
		e.SHA256 = fmt.Sprintf("%064d", n)
		e.Bytes, e.JobName = 32<<20, clip(strings.Repeat(`"`, 400))
		e.DocumentURI = clip(strings.Repeat(`\`, 400))
		counted.add(e, true)
	}
	summary := counted.summary("events above the limits, counted only")
	if line := encode(summary); len(line) > maxLine {
		t.Fatalf("%d bytes", len(line))
	}
}

func TestAnAddressToFetchIsListedBeforePrintsWithout(t *testing.T) {
	var counted tally
	for n := range 15 {
		counted.add(printOf("203.0.113.9", n), true)
	}
	for n := range 3 {
		e := printOf("203.0.113.9", 0)
		e.Operation, e.OperationID, e.SHA256, e.Bytes, e.JobName = "Print-URI", 0x0003, "", 0, ""
		e.DocumentURI = fmt.Sprintf(`http://example.invalid/%d sha256=made-up name="x"`, n)
		counted.add(e, true)
	}
	s := counted.summary("")
	all := strings.Join(s.Documents, "\n")
	for n := range 3 {
		if !strings.Contains(all, fmt.Sprintf(`uri="http://example.invalid/%d sha256=made-up name=\"x\""`, n)) {
			t.Fatalf("address %d is not quoted in the summary:\n%s", n, all)
		}
	}
	// The three prints that made room are still named by their checksum.
	for n := range 15 {
		if !named([]event{s}, fmt.Sprintf("sum%d", n)) {
			t.Fatalf("print %d is gone", n)
		}
	}
	if len(s.Documents) != maxDocuments {
		t.Fatalf("%d entries", len(s.Documents))
	}
}

func TestNetworksOnlyCount(t *testing.T) {
	g, _ := fakeClock(rates{sources: 1, dailyBytes: 1 << 20, prints: 5})
	g.admit(query("198.51.100.1"))
	for n := range 3 {
		g.admit(printOf("203.0.113.9", n))
	}
	var network []event
	for _, e := range drained(g, true) {
		if e.SrcNet != "" {
			network = append(network, e)
		}
	}
	if len(network) != 1 || network[0].Suppressed != 3 || network[0].Documents != nil || network[0].Checksums != nil ||
		!slices.Equal(network[0].Printed, []string{"Print-Job"}) {
		t.Fatalf("%+v", network)
	}
}
