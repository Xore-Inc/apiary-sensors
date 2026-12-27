package main

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type sent struct {
	to    netip.AddrPort
	reply []byte
}

type harness struct {
	s    *server
	out  *[]sent
	logs *bytes.Buffer
	now  time.Time
}

func newHarness() *harness {
	h := &harness{out: &[]sent{}, logs: &bytes.Buffer{}, now: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	log := newLogger("")
	log.out = h.logs
	h.s = newServer(log, func(b []byte, to netip.AddrPort) error {
		*h.out = append(*h.out, sent{to, append([]byte(nil), b...)})
		return nil
	})
	h.s.now = func() time.Time { return h.now }
	return h
}

func (h *harness) events() []event {
	var all []event
	for _, line := range strings.Split(strings.TrimSpace(h.logs.String()), "\n") {
		var e event
		if json.Unmarshal([]byte(line), &e) == nil {
			all = append(all, e)
		}
	}
	return all
}

// request builds a datagram with the given options' path.
func request(kind, code byte, id uint16, token []byte, path ...string) []byte {
	b := []byte{1<<6 | kind<<4 | byte(len(token)), code, byte(id >> 8), byte(id)}
	b = append(b, token...)
	last := 0
	for _, segment := range path {
		delta := optURIPath - last
		last = optURIPath
		if len(segment) >= 13 {
			b = append(b, byte(delta<<4|13), byte(len(segment)-13))
		} else {
			b = append(b, byte(delta<<4|len(segment)))
		}
		b = append(b, segment...)
	}
	return b
}

var client = netip.MustParseAddrPort("203.0.113.7:40000")

func (h *harness) ask(from netip.AddrPort, datagram []byte) []byte {
	before := len(*h.out)
	h.s.handle(datagram, from)
	if len(*h.out) == before {
		return nil
	}
	return (*h.out)[len(*h.out)-1].reply
}

// The shortest requests a client can make get whole answers.
func TestShortestRequestsAreAnswered(t *testing.T) {
	h := newHarness()
	for i, c := range []struct {
		path []string
		code byte
		body string
	}{
		{[]string{".well-known", "core"}, codeContent, resources},
		{[]string{"temp"}, codeContent, ""},
		{[]string{"hum"}, codeContent, ""},
		{[]string{"nothing"}, codeNotFound, ""},
		{nil, codeNotFound, ""},
	} {
		for _, token := range [][]byte{nil, {1, 2, 3, 4, 5, 6, 7, 8}} {
			q := request(typeCON, codeGET, uint16(100*i+len(token)), token, c.path...)
			r := h.ask(client, q)
			if r == nil || r[1] != c.code || len(r) > len(q) {
				t.Fatalf("%v token %d: reply %x to %x", c.path, len(token), r, q)
			}
			if c.body != "" && !strings.HasSuffix(string(r), c.body) {
				t.Fatalf("%v: %q", c.path, r)
			}
			if c.code == codeContent && !strings.Contains(string(r), "\xff") {
				t.Fatalf("%v: no payload", c.path)
			}
		}
	}
}

func TestValuesFitTheirNames(t *testing.T) {
	for seed := uint32(0); seed < 1000; seed += 7 {
		d := newDevice(seed)
		for at := time.Unix(1_700_000_000, 0); at.Unix() < 1_700_200_000; at = at.Add(317 * time.Second) {
			for _, name := range []string{"temp", "hum"} {
				v, _ := d.read(name, at)
				if len(v) > len(name) {
					t.Fatalf("%s=%q is longer than its name", name, v)
				}
				a, _ := strconv.ParseFloat(v, 64)
				w, _ := d.read(name, at.Add(10*time.Second))
				b, _ := strconv.ParseFloat(w, 64)
				if a-b > 1 || b-a > 1 {
					t.Fatalf("%s jumps from %s to %s", name, v, w)
				}
			}
		}
	}
}

// Whatever arrives, no reply is larger than what it answers.
func TestNoReplyIsLargerThanItsRequest(t *testing.T) {
	h := newHarness()
	r := rand.New(rand.NewPCG(1, 2))
	paths := [][]string{{".well-known", "core"}, {"temp"}, {"hum"}, {"x"}, nil, {".well-known"}}
	check := func(i int, q []byte) {
		h.now = h.now.Add(time.Second) // the rate limit never gets in the way
		from := netip.AddrPortFrom(client.Addr(), uint16(1+i%60000))
		if reply := h.ask(from, q); len(reply) > len(q) {
			t.Fatalf("reply %x is larger than request %x", reply, q)
		}
	}
	for i := 0; i < 200_000; i++ {
		token := make([]byte, r.IntN(9))
		q := request(byte(r.IntN(4)), byte(r.IntN(8)), uint16(r.IntN(8)), token, paths[r.IntN(len(paths))]...)
		for n := r.IntN(4); n > 0; n-- {
			q = append(q, byte(r.IntN(256)))
		}
		switch r.IntN(4) {
		case 0: // damaged
			q[r.IntN(len(q))] ^= byte(1 << r.IntN(8))
		case 1: // cut
			q = q[:r.IntN(len(q)+1)]
		case 2: // noise
			q = make([]byte, r.IntN(40))
			for j := range q {
				q[j] = byte(r.IntN(256))
			}
			if len(q) > 0 {
				q[0] = 0x40 | q[0]&0x3f
			}
		}
		check(i, q)
	}
}

// The one place that sends refuses a larger reply, whoever made it.
func TestSendRefusesALargerReply(t *testing.T) {
	h := newHarness()
	if sent, why := h.s.reply(make([]byte, 11), client, 10); sent || why == "" || len(*h.out) != 0 {
		t.Fatal("sent")
	}
}

func TestResponsesAndAcknowledgementsAreNeverAnswered(t *testing.T) {
	h := newHarness()
	for _, q := range [][]byte{
		request(typeCON, codeContent, 1, []byte{1}, "temp"),
		request(typeACK, codeGET, 2, nil, "temp"),
		request(typeRST, codeEmpty, 3, nil),
		request(typeNON, codeEmpty, 4, nil),
	} {
		if r := h.ask(client, q); r != nil {
			t.Fatalf("%x answered with %x", q, r)
		}
	}
}

func TestARetransmissionIsNoNewObservation(t *testing.T) {
	h := newHarness()
	q := request(typeCON, codeGET, 7, []byte{9}, "temp")
	first := h.ask(client, q)
	h.now = h.now.Add(2 * time.Hour / 60)
	again := h.ask(client, q)
	if !bytes.Equal(first, again) {
		t.Fatalf("%x then %x", first, again)
	}
	// The same ID after its lifetime is a new exchange.
	h.now = h.now.Add(exchangeLifetime)
	h.ask(client, q)
	var names []string
	for _, e := range h.events() {
		names = append(names, e.Event)
	}
	if strings.Join(names, " ") != "read duplicate read" {
		t.Fatal(names)
	}
}

// Two clients behind one address may use the same message ID and token.
func TestTwoClientsOnOneAddress(t *testing.T) {
	h := newHarness()
	other := netip.AddrPortFrom(client.Addr(), 40001)
	q := request(typeCON, codeGET, 7, []byte{9}, "temp")
	h.ask(client, q)
	h.ask(other, q)
	h.ask(client, q)
	e := h.events()
	if len(e) != 3 || e[0].Event != "read" || e[1].Event != "read" || e[2].Event != "duplicate" || e[0].Session == e[1].Session {
		t.Fatal(e)
	}
}

func TestWritesChangeNothing(t *testing.T) {
	h := newHarness()
	q := append(request(typeCON, codePUT, 1, nil, "temp"), 0xff, '9', '9')
	if r := h.ask(client, q); r == nil || r[1] != codeMethodNotAllowed {
		t.Fatalf("%x", r)
	}
	if v, _ := h.s.device.read("temp", h.now); v == "99" {
		t.Fatal("changed")
	}
	if e := h.events()[0]; e.Event != "write_attempt" || e.BodyBytes != 2 || e.BodySHA256 == "" {
		t.Fatal(e)
	}
}

func TestPingIsReset(t *testing.T) {
	h := newHarness()
	if r := h.ask(client, []byte{0x40, 0, 0x12, 0x34}); !bytes.Equal(r, []byte{0x70, 0, 0x12, 0x34}) {
		t.Fatalf("%x", r)
	}
	loop := netip.MustParseAddrPort("127.0.0.1:5000")
	before := len(h.events())
	if h.ask(loop, []byte{0x40, 0, 0, 1}) == nil || len(h.events()) != before {
		t.Fatal("the health check is answered and not logged")
	}
}

// A flood from one address uses its own share only, and memory and log stay
// bounded with many addresses.
func TestAFloodBlocksOnlyItself(t *testing.T) {
	h := newHarness()
	for i := range 20_000 {
		h.ask(netip.AddrPortFrom(client.Addr(), uint16(1000+i)), request(typeCON, codeGET, uint16(i), nil, "temp"))
	}
	if n := len(*h.out); n != 20 {
		t.Fatalf("one address got %d replies", n)
	}
	other := netip.MustParseAddrPort("198.51.100.9:5000")
	if h.ask(other, request(typeCON, codeGET, 1, nil, "temp")) == nil {
		t.Fatal("another visitor is not answered")
	}
	for i := range 100_000 {
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 7)
		h.ask(from, request(typeCON, codeGET, 1, nil, "temp"))
	}
	if len(h.s.seen) > seenSize || len(h.s.order) > seenSize || len(*h.out) > 200 {
		t.Fatal(len(h.s.seen), len(*h.out))
	}
	if n := len(h.events()); n > 700 {
		t.Fatalf("%d log lines", n)
	}
	before := len(h.events())
	h.s.log.flush()
	e := h.events()
	if len(e) != before+1 || e[before].Event != "flood" || e[before].Suppressed["read"] == 0 {
		t.Fatal("no summary")
	}
}

func TestLogFolderStaysBounded(t *testing.T) {
	dir := t.TempDir()
	l := newLogger(filepath.Join(dir, "coap.json"))
	l.out = &bytes.Buffer{}
	for range 30 {
		l.size = maxBytes
		l.write(event{Event: "read"})
	}
	files, _ := os.ReadDir(dir)
	if len(files) != keep+1 {
		t.Fatal(len(files))
	}
}

func TestSpecialSourcesAreNotAnswered(t *testing.T) {
	h := newHarness()
	for _, from := range []string{"255.255.255.255:5", "0.0.0.0:5", "224.0.1.187:5683", "169.254.1.1:5", "[ff02::fd]:5683", "203.0.113.7:0"} {
		if h.ask(netip.MustParseAddrPort(from), request(typeCON, codeGET, 1, nil, "temp")) != nil {
			t.Fatal(from)
		}
	}
}

func TestAFloodDoesNotStopTheHealthCheck(t *testing.T) {
	h := newHarness()
	for i := range 5000 {
		h.ask(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 7), request(typeCON, codeGET, 1, nil, "temp"))
	}
	if h.ask(netip.MustParseAddrPort("127.0.0.1:5000"), []byte{0x40, 0, 0, 1}) == nil {
		t.Fatal("no reset for the health check")
	}
}

func TestWithARelayOnlyItIsHeard(t *testing.T) {
	h := newHarness()
	h.s.peer = netip.MustParseAddr("10.8.0.1")
	q := request(typeCON, codeGET, 1, nil, "temp")
	for _, from := range []string{"10.200.79.255:5", "203.0.113.7:5"} {
		if h.ask(netip.MustParseAddrPort(from), q) != nil {
			t.Fatal(from)
		}
	}
	if h.ask(netip.MustParseAddrPort("10.8.0.1:40000"), q) == nil {
		t.Fatal("the relay is not heard")
	}
}
