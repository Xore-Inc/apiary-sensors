package main

import (
	"net/netip"
	"sync"
	"time"
)

const (
	reportEvery = time.Minute // one report per token and source
	reportsKept = 10000       // pairs remembered at once
)

// reports keeps one visitor from filling the event store by opening the same
// token again and again. The first visit is always reported.
type reports struct {
	mu   sync.Mutex
	last map[reportKey]time.Time
}

type reportKey struct{ token, source string }

// newReportKey counts an IPv6 /64 as one source, like the listener (peerOf). The
// source can come from a request header: whatever is not an address counts as one
// source too, so nobody can store long texts here.
func newReportKey(token, source string) reportKey {
	addr, err := netip.ParseAddr(source)
	if err != nil {
		return reportKey{token, "not an address"}
	}
	if addr = addr.Unmap().WithZone(""); addr.Is6() {
		network, _ := addr.Prefix(64)
		return reportKey{token, network.String()}
	}
	return reportKey{token, addr.String()}
}

func (r *reports) due(key reportKey, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at, ok := r.last[key]; ok && now.Sub(at) < reportEvery {
		return false
	}
	if len(r.last) >= reportsKept {
		for k, at := range r.last {
			if now.Sub(at) >= reportEvery {
				delete(r.last, k)
			}
		}
	}
	// Still full: forget everything. Reporting twice is better than not at all.
	if r.last == nil || len(r.last) >= reportsKept {
		r.last = map[reportKey]time.Time{}
	}
	r.last[key] = now
	return true
}

// failed lets the next visit report, because this one did not get through.
func (r *reports) failed(key reportKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.last, key)
}
