package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type record struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *record) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}

func (r *record) events() []event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []event
	for d := json.NewDecoder(bytes.NewReader(r.buf.Bytes())); ; {
		var e event
		if d.Decode(&e) != nil {
			return out
		}
		out = append(out, e)
	}
}

func (r *record) wait(t *testing.T, name string) event {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		for _, e := range r.events() {
			if e.Event == name {
				return e
			}
		}
	}
	t.Fatalf("no %s event in %+v", name, r.events())
	return event{}
}

type camtest struct {
	s         *server
	log       *record
	rtsp, web string
}

func start(t *testing.T, l limits, proxy bool) *camtest {
	t.Helper()
	log := newLogger("")
	rec := &record{}
	log.out = rec
	s := newServer(l, log)
	media, err := s.listen("127.0.0.1:0", s.rtspPort, proxy)
	if err != nil {
		t.Fatal(err)
	}
	services, err := s.listen("127.0.0.1:0", s.httpPort, proxy)
	if err != nil {
		t.Fatal(err)
	}
	web := s.web()
	go s.accept(media)
	go web.Serve(services)
	t.Cleanup(func() { web.Close() })
	return &camtest{s, rec, media.Addr().String(), services.Addr().String()}
}

type client struct {
	t    *testing.T
	c    net.Conn
	br   *bufio.Reader
	cseq int
}

func dial(t *testing.T, addr, preamble string) *client {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	c.(*net.TCPConn).SetReadBuffer(16 << 10)
	io.WriteString(c, preamble)
	return &client{t: t, c: c, br: bufio.NewReader(c)}
}

// packet reads one interleaved media packet.
func (c *client) packet() (byte, []byte) {
	c.t.Helper()
	var head [4]byte
	if _, err := io.ReadFull(c.br, head[:]); err != nil {
		c.t.Fatal(err)
	}
	b := make([]byte, binary.BigEndian.Uint16(head[2:]))
	if _, err := io.ReadFull(c.br, b); err != nil {
		c.t.Fatal(err)
	}
	return head[1], b
}

// do sends a request and returns the response's status and headers, passing
// over media that arrives before it.
func (c *client) do(method, target string, headers ...string) (int, string) {
	c.t.Helper()
	c.cseq++
	req := fmt.Sprintf("%s %s RTSP/1.0\r\nCSeq: %d\r\n%s\r\n", method, target, c.cseq, strings.Join(append(headers, ""), "\r\n"))
	if _, err := io.WriteString(c.c, req); err != nil {
		c.t.Fatal(err)
	}
	for {
		first, err := c.br.Peek(1)
		if err != nil {
			c.t.Fatal(err)
		}
		if first[0] != '$' {
			break
		}
		c.packet()
	}
	var head strings.Builder
	for {
		l, err := c.br.ReadString('\n')
		if err != nil {
			c.t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
		head.WriteString(l)
	}
	var code int
	fmt.Sscanf(head.String(), "RTSP/1.0 %d", &code)
	if m := regexp.MustCompile(`Content-Length: (\d+)`).FindStringSubmatch(head.String()); m != nil {
		var n int
		fmt.Sscan(m[1], &n)
		io.CopyN(io.Discard, c.br, int64(n))
	}
	return code, head.String()
}

const tcp = "Transport: RTP/AVP/TCP;unicast;interleaved=0-1"

func (c *client) setup(url string) string {
	c.t.Helper()
	code, head := c.do("SETUP", url+"/trackID=1", tcp)
	if code != 200 {
		c.t.Fatal(head)
	}
	return "Session: " + regexp.MustCompile(`Session: ([0-9A-F]+)`).FindStringSubmatch(head)[1]
}

func post(t *testing.T, addr, body string) (int, string) {
	t.Helper()
	res, err := http.Post("http://"+addr+"/onvif/media_service", "application/soap+xml",
		strings.NewReader(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>`+body+`</s:Body></s:Envelope>`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

func TestOnvifAddressThenStreamThenTeardown(t *testing.T) {
	ct := start(t, defaultLimits(), false)
	code, out := post(t, ct.web, `<GetStreamUri><ProfileToken>Profile_1</ProfileToken></GetStreamUri>`)
	uri := regexp.MustCompile(`rtsp://127\.0\.0\.1:554(/stream1\?sid=[0-9a-f]{16})`).FindStringSubmatch(out)
	if code != 200 || uri == nil {
		t.Fatal(code, out)
	}
	issued := ct.log.wait(t, "stream_uri")
	url := "rtsp://" + ct.rtsp + uri[1]
	c := dial(t, ct.rtsp, "")
	if code, _ := c.do("DESCRIBE", url); code != 200 {
		t.Fatal(code)
	}
	if got := ct.log.wait(t, "describe"); got.TicketSession != issued.Session || got.Session == issued.Session {
		t.Fatalf("describe not joined to the ONVIF request: %+v", got)
	}
	session := c.setup("rtsp://" + ct.rtsp + "/stream1")
	if code, head := c.do("PLAY", url, session); code != 200 {
		t.Fatal(head)
	}
	// One whole frame, put back together, is a picture.
	var scan, tables []byte
	for {
		channel, p := c.packet()
		if channel != 0 || p[1]&0x7f != 26 {
			t.Fatal(channel, p[1])
		}
		payload := p[12:]
		body := payload[8:]
		if payload[1]|payload[2]|payload[3] == 0 {
			tables, body = body[4:132], body[132:]
		}
		scan = append(scan, body...)
		if p[1]&0x80 != 0 {
			break
		}
	}
	f, err := ct.s.camera.frame(time.Now())
	if err != nil || len(tables) != 128 || len(scan) == 0 {
		t.Fatal(err, len(tables), len(scan))
	}
	if img, err := jpeg.Decode(bytes.NewReader(f.jpeg)); err != nil || img.Bounds().Dx() != width || img.Bounds().Dy() != height {
		t.Fatal(err)
	}
	// An RTCP receiver report from the client is counted; nothing else is.
	c.c.Write([]byte{'$', 1, 0, 8, 0x80, 201, 0, 1, 0, 0, 0, 1})
	time.Sleep(50 * time.Millisecond)
	if code, _ := c.do("TEARDOWN", url, session); code != 200 {
		t.Fatal(code)
	}
	media := ct.log.wait(t, "media")
	if media.Frames < 1 || media.Bytes < int64(len(scan)) || media.ReceiverReports != 1 || media.Reason != "teardown" {
		t.Fatalf("%+v", media)
	}
	if ct.s.streams.open != 0 {
		t.Fatal("the stream's place was not given back")
	}
}

func TestOnlyInsideTheConnectionAndOnlyItsOwnSession(t *testing.T) {
	ct := start(t, defaultLimits(), false)
	c := dial(t, ct.rtsp, "")
	url := "rtsp://" + ct.rtsp + "/stream1"
	if code, _ := c.do("SETUP", url+"/trackID=1", "Transport: RTP/AVP;unicast;client_port=5000-5001"); code != 461 {
		t.Fatal(code)
	}
	if code, _ := c.do("PLAY", url, "Session: 00000000"); code != 454 {
		t.Fatal(code)
	}
	if code, _ := c.do("DESCRIBE", "rtsp://"+ct.rtsp+"/other"); code != 404 {
		t.Fatal(code)
	}
}

func TestPlaysAreBoundedAndASlowReaderIsDropped(t *testing.T) {
	l := defaultLimits()
	l.streams, l.streamsEach, l.write = 3, 2, 300*time.Millisecond
	ct := start(t, l, true)
	url := "rtsp://camera/stream1"
	play := func(source string) (*client, int) {
		c := dial(t, ct.rtsp, "PROXY TCP4 "+source+" 10.0.0.1 40000 554\r\n")
		session := c.setup(url)
		code, _ := c.do("PLAY", url, session)
		return c, code
	}
	for i, want := range []int{200, 200, 453} { // one address, behind one NAT or not
		if _, code := play("192.0.2.7"); code != want {
			t.Fatal(i, code)
		}
	}
	other, code := play("198.51.100.9")
	if code != 200 {
		t.Fatal("another address was shut out:", code)
	}
	if _, code := play("203.0.113.5"); code != 453 {
		t.Fatal("over the total:", code)
	}
	// None of them reads any more: the writes time out and the places free up.
	_ = other
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		ct.s.streams.mu.Lock()
		open := ct.s.streams.open
		ct.s.streams.mu.Unlock()
		if open == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("slow readers still hold places:", open)
		}
	}
	if got := ct.log.wait(t, "media"); got.Reason != "not taken" || !strings.Contains("192.0.2.7 198.51.100.9", got.SrcIP) {
		t.Fatalf("%+v", got)
	}
}

func TestTheDaysMediaRunsOut(t *testing.T) {
	l := defaultLimits()
	l.dailyBytes = 1000
	ct := start(t, l, false)
	res, err := http.Get("http://" + ct.web + "/onvif/snapshot")
	if err != nil || res.StatusCode != 503 {
		t.Fatal(err, res.StatusCode)
	}
}

func TestOnvifRefusesChangesAndKeepsCredentials(t *testing.T) {
	ct := start(t, defaultLimits(), false)
	body := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><Security><UsernameToken>` +
		`<Username>admin</Username><Password Type="http://x#PasswordText">12345</Password></UsernameToken></Security></s:Header>` +
		`<s:Body><SystemReboot/></s:Body></s:Envelope>`
	res, err := http.Post("http://"+ct.web+"/onvif/device_service", "text/xml", strings.NewReader(body))
	if err != nil || res.StatusCode != 400 {
		t.Fatal(err)
	}
	e := ct.log.wait(t, "write_attempt")
	if e.Operation != "SystemReboot" || e.Username != "admin" || e.Password != "12345" || e.AuthScheme != "ws-PasswordText" {
		t.Fatalf("%+v", e)
	}
	if code, out := post(t, ct.web, `<Nonsense/>`); code != 500 || !strings.Contains(out, "ActionNotSupported") {
		t.Fatal(code, out)
	}
	if code, _ := post(t, ct.web, `<GetProfiles>`); code != 400 {
		t.Fatal(code)
	}
	res, _ = http.Get("http://" + ct.web + "/admin")
	if res.StatusCode != 404 {
		t.Fatal(res.StatusCode)
	}
}

func TestOneSourceCannotHoldEveryConnection(t *testing.T) {
	l := defaultLimits()
	l.perSource = 2
	ct := start(t, l, false)
	for range 2 {
		c := dial(t, ct.rtsp, "")
		if code, _ := c.do("OPTIONS", "*"); code != 200 {
			t.Fatal(code)
		}
	}
	c := dial(t, ct.rtsp, "")
	io.WriteString(c.c, "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")
	if n, _ := c.br.Read(make([]byte, 1)); n != 0 {
		t.Fatal("a third connection was served")
	}
	if e := ct.log.wait(t, "rejected"); e.Port != 554 || e.SrcPort == 0 || e.Session == "" {
		t.Fatalf("%+v", e)
	}
}

// A client that only sends RTCP does not keep its connection for ever.
func TestAConnectionEndsHoweverBusyItIs(t *testing.T) {
	l := defaultLimits()
	l.lifetime = 300 * time.Millisecond
	ct := start(t, l, false)
	c := dial(t, ct.rtsp, "")
	for range 100 {
		if _, err := c.c.Write([]byte{'$', 1, 0, 4, 0, 0, 0, 0}); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("still connected")
}

// One address that takes all it can leaves the day's media to the others.
func TestOneSourceCannotUseUpTheDay(t *testing.T) {
	l := defaultLimits()
	l.sourceBytes = 100_000
	ct := start(t, l, false)
	s := ct.s
	for range 1000 {
		s.spend("192.0.2.1", 10_000)
	}
	if s.spend("192.0.2.1", 10_000) {
		t.Fatal("one source has no share")
	}
	if !s.spend("198.51.100.2", 10_000) {
		t.Fatal("another source was shut out")
	}
}

// Whoever comes after the table of sources is full has a share too, one for all.
func TestTheShareHoldsWhenTheTableIsFull(t *testing.T) {
	l := defaultLimits()
	l.sourceBytes = 100_000
	s := start(t, l, false).s
	for i := range maxSpenders {
		s.spend(fmt.Sprintf("192.%d.%d.1", i/200, i%200), 1)
	}
	got := 0
	for range 100 {
		if s.spend("198.51.100.2", 10_000) {
			got++
		}
	}
	if got != 10 || len(s.used) > maxSpenders+1 {
		t.Fatal(got, len(s.used))
	}
	if !s.spend("192.0.0.1", 10_000) {
		t.Fatal("a source of the table lost its share")
	}
}

func TestSnapshotsHaveARate(t *testing.T) {
	ct := start(t, defaultLimits(), false)
	got := 0
	for range 20 {
		res, err := http.Get("http://" + ct.web + "/onvif/snapshot")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode == 200 {
			got++
		}
	}
	if got != 5 {
		t.Fatal(got)
	}
}

// When all places are taken, the connection that is quiet longest makes room.
func TestAQuietConnectionMakesRoom(t *testing.T) {
	l := defaultLimits()
	l.connections, l.perSource = 3, 2
	ct := start(t, l, true)
	var held []*client
	for i := range 3 {
		c := dial(t, ct.rtsp, fmt.Sprintf("PROXY TCP4 203.0.113.%d 192.0.2.1 4000 554\r\n", 10+i))
		if code, _ := c.do("OPTIONS", "*"); code != 200 {
			t.Fatal(code)
		}
		held = append(held, c)
	}
	next := dial(t, ct.rtsp, "PROXY TCP4 203.0.113.20 192.0.2.1 4000 554\r\n")
	io.WriteString(next.c, "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")
	if n, _ := next.br.Read(make([]byte, 1)); n != 0 {
		t.Fatal("somebody busy lost the place")
	}
	time.Sleep(quiet / 2)
	for _, c := range held[1:] {
		c.do("OPTIONS", "*")
	}
	time.Sleep(quiet/2 + 100*time.Millisecond)
	next = dial(t, ct.rtsp, "PROXY TCP4 203.0.113.21 192.0.2.1 4000 554\r\n")
	if code, _ := next.do("OPTIONS", "*"); code != 200 {
		t.Fatal(code)
	}
	if e := ct.log.wait(t, "given_up"); e.SrcIP != "203.0.113.10" {
		t.Fatalf("%+v", e)
	}
	for _, c := range held[1:] {
		if code, _ := c.do("OPTIONS", "*"); code != 200 {
			t.Fatal(code)
		}
	}
}

// A few busy addresses do not hide what a new one does.
func TestAFloodDoesNotHideOthers(t *testing.T) {
	l := newLogger("").lines
	now := time.Unix(1e9, 0)
	for range 600 {
		now = now.Add(100 * time.Millisecond)
		for i := range 15 {
			l.allow(fmt.Sprintf("203.0.113.%d", i), now)
		}
	}
	heard := 0
	for range 50 {
		if l.allow("198.51.100.1", now) {
			heard++
		}
	}
	if heard < 20 {
		t.Fatal(heard)
	}
}
