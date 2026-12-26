package main

import (
	"io"
	"os"
	"path/filepath"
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
			if g.allow(address) {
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
	total := 0
	for _, e := range g.drain() {
		if e.Event != "flood" {
			t.Fatalf("event %q", e.Event)
		}
		total += e.Suppressed
	}
	if total != 9+8+4 {
		t.Fatalf("counted %d", total)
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
