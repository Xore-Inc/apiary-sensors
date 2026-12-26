package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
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

func TestFloodIsCountedNotWritten(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := newBudget(rates{sourceBurst: 3, sourcePerSecond: 1, totalBurst: 5, totalPerSecond: 1, sources: 2})
	g.now = func() time.Time { return now }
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
	for _, e := range g.drain() {
		if e.SrcNet != "" {
			networks++
		}
		if e.Event != "flood" {
			t.Fatalf("event %q", e.Event)
		}
		total += e.Suppressed
	}
	if total != 9+8+4 {
		t.Fatalf("counted %d", total)
	}
	if networks != 1 {
		t.Fatalf("%d summaries of a network", networks)
	}
	now = now.Add(time.Hour)
	if len(g.drain()) != 0 || len(g.sources) != 0 {
		t.Fatalf("quiet sources are kept: %d", len(g.sources))
	}
	if got := written("203.0.113.6", 4); got != 3 {
		t.Fatalf("after quiet: %d", got)
	}
}

func TestLogFolderStaysBounded(t *testing.T) {
	dir := t.TempDir()
	l := newLogger(filepath.Join(dir, "ipp.json"), 1000)
	l.out, l.keep = io.Discard, 3
	l.budget = newBudget(rates{sourceBurst: 1e6, sourcePerSecond: 1, totalBurst: 1e6, totalPerSecond: 1, sources: 4})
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

// Cheap requests must not use up the room of the events that matter.
func TestWorkIsRecordedUnderAFlood(t *testing.T) {
	g := newBudget(defaultRates())
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	query := event{Event: "ipp_request", SrcIP: "203.0.113.5", Operation: "Get-Printer-Attributes", OperationID: 0x000b}
	for range 150 {
		g.admit(query)
	}
	print := query
	print.Operation, print.OperationID, print.Bytes, print.Attributes = "Print-Job", 0x0002, 9, []string{"job-name=x"}
	written, ok := g.admit(print)
	if !ok || written.Bytes != 9 || written.Attributes != nil || !written.Shortened {
		t.Fatalf("print under a flood: %v %+v", ok, written)
	}
	fetch := query
	fetch.DocumentURI = "http://192.0.2.9/x"
	if _, ok := g.admit(fetch); !ok {
		t.Fatal("an address to fetch was not written")
	}
	// The second allowance is bounded too, and the summary names what it held.
	count := 0
	for range 100 {
		if _, ok := g.admit(print); ok {
			count++
		}
	}
	if count != 28 {
		t.Fatalf("%d more prints written", count)
	}
	made := query
	made.Operation, made.OperationID = "operation_0x7abc", 0x7abc
	g.admit(made)
	out := g.drain()
	if len(out) != 1 || strings.Join(out[0].Operations, " ") != "Get-Printer-Attributes=50 Print-Job=72 other operation=1" {
		t.Fatalf("summary %+v", out)
	}
}

// A full table of sources must not mean silence.
func TestFullTableStillRecords(t *testing.T) {
	g := newBudget(defaultRates())
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	for n := range 1100 {
		g.admit(event{Event: "connect", SrcIP: fmt.Sprintf("2001:db8:%x::1", n)})
	}
	if _, ok := g.admit(event{Event: "connect", SrcIP: "203.0.113.5"}); ok {
		t.Fatal("the total was not used up by 1100 sources")
	}
	print := event{Event: "ipp_request", SrcIP: "203.0.113.5", Operation: "Print-Job", OperationID: 0x0002, Bytes: 9}
	if written, ok := g.admit(print); !ok || written.SrcIP != "203.0.113.5" {
		t.Fatal("the print of an untracked source was not written")
	}
	found := false
	for _, e := range g.drain() {
		if e.SrcNet == "203.0.113.0/24" {
			found = e.SrcIP == "203.0.113.5" && e.Suppressed == 1
		}
	}
	if !found {
		t.Fatal("no summary with the visitor's network")
	}
	if len(g.sources) > g.rates.sources || len(g.ranges) != 0 {
		t.Fatalf("%d sources, %d networks kept", len(g.sources), len(g.ranges))
	}
}

// However many networks there are, what is kept and written stays bounded.
func TestNetworksStayBounded(t *testing.T) {
	g := newBudget(rates{sources: 4})
	for n := range 3000 {
		g.admit(event{Event: "connect", SrcIP: fmt.Sprintf("10.%d.%d.1", n/250, n%250)})
	}
	if len(g.ranges) > 4+1 {
		t.Fatalf("%d networks", len(g.ranges))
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
