package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReportsOncePerTokenSourceAndMinute(t *testing.T) {
	var r reports
	now := time.Now()
	first := newReportKey("a", "2001:db8::1")
	for _, c := range []struct {
		key  reportKey
		at   time.Duration
		want bool
	}{
		{first, 0, true},
		{first, 59 * time.Second, false},
		{newReportKey("a", "2001:db8::ffff:2"), time.Second, false}, // the same /64
		{newReportKey("a", "2001:db8:0:1::1"), time.Second, true},
		{newReportKey("b", "2001:db8::1"), time.Second, true},
		{newReportKey("a", "192.0.2.1"), time.Second, true},
		{newReportKey("a", "::ffff:192.0.2.1"), time.Second, false},
		{first, time.Minute, true},
	} {
		if got := r.due(c.key, now.Add(c.at)); got != c.want {
			t.Errorf("%v after %v: %v, want %v", c.key, c.at, got, c.want)
		}
	}
	for i := range 3 * reportsKept {
		if !r.due(newReportKey("c", fmt.Sprintf("198.18.%d.%d", i>>8, i&255)), now) {
			t.Fatal("a full table keeps a first visit from being reported")
		}
		if len(r.last) > reportsKept {
			t.Fatalf("%d pairs remembered", len(r.last))
		}
	}
}

func TestATextThatIsNoAddressIsNotKept(t *testing.T) {
	var r reports
	now := time.Now()
	for i := range 300 {
		key := newReportKey("a", fmt.Sprint(i, strings.Repeat("x", 1<<20)))
		if got := r.due(key, now); got != (i == 0) {
			t.Fatalf("text %d: due = %v", i, got)
		}
	}
	for key := range r.last {
		if len(r.last) != 1 || len(key.source) > 45 {
			t.Fatalf("%d sources kept, one %d bytes long", len(r.last), len(key.source))
		}
	}
}

func TestAFailedReportIsTriedAgainOnTheNextVisit(t *testing.T) {
	calls, answer := 0, http.StatusBadGateway
	adapter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(answer)
	}))
	defer adapter.Close()
	rt := &router{adapterURL: adapter.URL, httpClient: adapter.Client()}
	for i, want := range []int{1, 2, 2} {
		rt.redisAddr = fakeRedis(t, map[string]string{"type": "dns"})
		rt.maybeBackstopAlert(strings.Repeat("a", 25), hitInfo{srcIP: "198.51.100.7"})
		if calls != want {
			t.Fatalf("visit %d: %d reports, want %d", i+1, calls, want)
		}
		answer = http.StatusOK
	}
}
