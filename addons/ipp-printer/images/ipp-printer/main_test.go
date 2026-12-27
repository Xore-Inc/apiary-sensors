package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

type running struct {
	addr string
	log  string
	dir  string
}

func start(t *testing.T, change func(*limits)) running {
	t.Helper()
	l := defaultLimits()
	l.document = 1 << 20
	if change != nil {
		change(&l)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "ipp.json")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	log := newLogger(path, 0)
	log.out = io.Discard
	go newServer(l, log, newPrinter(7)).accept(&proxyListener{ln})
	return running{addr: ln.Addr().String(), log: path, dir: dir}
}

// events waits until the log holds n lines and returns them.
func (r running) events(t *testing.T, n int) []event {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		data, _ := os.ReadFile(r.log)
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) >= n && lines[0] != "" {
			out := make([]event, len(lines))
			for i, line := range lines {
				if err := json.Unmarshal([]byte(line), &out[i]); err != nil {
					t.Fatalf("log line %q: %v", line, err)
				}
			}
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d events, log has %q", n, data)
		}
	}
}

func request1(op uint16, extra ...attribute) []byte {
	m := &message{major: 2, minor: 0, code: op, requestID: 42}
	attrs := append([]attribute{
		{name: "attributes-charset", values: texts(vCharset, "utf-8")},
		{name: "attributes-natural-language", values: texts(vLanguage, "en")},
		{name: "printer-uri", values: texts(vURI, "ipp://192.0.2.10:631/ipp/print")},
	}, extra...)
	return m.encode([]group{{tagOperation, attrs}})
}

func attr(name string, tag byte, v string) attribute {
	return attribute{name: name, values: texts(tag, v)}
}

type answer struct {
	status int
	header http.Header
	msg    *message
}

// post sends one IPP request with a PROXY header naming source.
func (r running) post(t *testing.T, source string, body []byte) answer {
	t.Helper()
	c, br := r.dial(t, source)
	fmt.Fprintf(c, "POST /ipp/print HTTP/1.1\r\nHost: 192.0.2.10:631\r\nContent-Type: application/ipp\r\nUser-Agent: test\r\nContent-Length: %d\r\n\r\n", len(body))
	c.Write(body)
	return read(t, br)
}

func (r running) dial(t *testing.T, source string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if source != "" {
		fmt.Fprintf(c, "PROXY TCP4 %s 10.8.0.2 40000 19631\r\n", source)
	}
	return c, bufio.NewReader(c)
}

func read(t *testing.T, br *bufio.Reader) answer {
	t.Helper()
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: res.StatusCode, header: res.Header}
	if len(body) > 0 {
		if a.msg, err = readMessage(bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

const visitor = "198.51.100.7"

func TestPrinterAttributes(t *testing.T) {
	r := start(t, nil)
	a := r.post(t, visitor, request1(0x000b))
	if a.status != 200 || a.msg.code != stOK || a.msg.requestID != 42 || a.msg.major != 2 {
		t.Fatalf("status %d, ipp %04x, id %d", a.status, a.msg.code, a.msg.requestID)
	}
	for name, want := range map[string]string{
		"printer-make-and-model":          printerModel,
		"printer-firmware-string-version": printerFirmware,
		"printer-uri-supported":           "ipp://192.0.2.10:631/ipp/print",
	} {
		if got := a.msg.first(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	e := r.events(t, 1)[0]
	if e.Event != "ipp_request" || e.Operation != "Get-Printer-Attributes" || e.SrcIP != visitor || e.SrcPort != 40000 ||
		e.Port != 631 || e.Status != "successful-ok" || e.Session == "" || e.Sensor != "ipp-printer" {
		t.Fatalf("event %+v", e)
	}
	only := r.post(t, visitor, request1(0x000b, attr("requested-attributes", vKeyword, "printer-make-and-model")))
	n := 0
	for _, x := range only.msg.attrs {
		if x.group == tagPrinter {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("asked for one attribute, got %d", n)
	}
}

// Transport success is not the operation's success: every request is one
// event with its own session, request id and outcome, and a request that got
// no reply claims none.
func TestOutcomePerRequest(t *testing.T) {
	r := start(t, nil)
	m := &message{major: 2, code: 0x0004, requestID: 42}
	op := []attribute{
		{name: "attributes-charset", values: texts(vCharset, "utf-8")},
		{name: "attributes-natural-language", values: texts(vLanguage, "en")},
		{name: "printer-uri", values: texts(vURI, "ipp://192.0.2.10/ipp/print")},
	}
	qualified := m.encode([]group{{tagOperation, op}, {tagJob, []attribute{attr("x-vendor-option", vKeyword, "on")}}})
	got := r.post(t, visitor, qualified)
	if got.msg.code != stOKIgnored || got.msg.get(tagUnsupport, "x-vendor-option") == nil {
		t.Fatalf("qualified: %04x", got.msg.code)
	}
	r.events(t, 1) // the line is written after the reply: keep the order
	strict := r.post(t, visitor, m.encode([]group{{tagOperation, append(op, attribute{name: "ipp-attribute-fidelity", values: []value{boolValue(true)}})},
		{tagJob, []attribute{attr("x-vendor-option", vKeyword, "on")}}}))
	if strict.msg.code != stNotSupported {
		t.Fatalf("fidelity: %04x", strict.msg.code)
	}
	r.events(t, 2)
	r.post(t, "203.0.113.9", request1(0x4002))
	r.events(t, 3)
	// A third request ends before its body does: no reply, no outcome.
	c, _ := r.dial(t, "203.0.113.9")
	io.WriteString(c, "POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: 500\r\n\r\n"+string(request1(0x000b)))
	c.(*net.TCPConn).CloseWrite()
	events := r.events(t, 4)
	if events[0].Status != "successful-ok-ignored-or-substituted-attributes" || events[0].HTTPStatus != 200 {
		t.Fatalf("first %+v", events[0])
	}
	if events[2].Status != "server-error-operation-not-supported" || events[2].HTTPStatus != 200 || events[2].RequestID != events[0].RequestID || events[2].Session == events[0].Session {
		t.Fatalf("third %+v", events[2])
	}
	if events[3].Event != "aborted" || events[3].Status != "" || events[3].HTTPStatus != 0 || events[3].Operation != "Get-Printer-Attributes" {
		t.Fatalf("fourth %+v", events[3])
	}
}

// The UUID is made once per installation and then kept.
func TestDeviceUUIDIsKept(t *testing.T) {
	folder := func() *os.Root {
		root, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		return root
	}
	root := folder()
	first := deviceUUID(root)
	if !uuidForm.MatchString(first) || deviceUUID(root) != first {
		t.Fatalf("not kept: %q", first)
	}
	if other := deviceUUID(folder()); other == first {
		t.Fatal("two installations share a UUID")
	}
}

func TestPrintJobKeepsOnlySizeAndChecksum(t *testing.T) {
	r := start(t, nil)
	doc := []byte("%!PS synthetic test page SECRET-MARKER")
	a := r.post(t, visitor, append(request1(0x0002, attr("job-name", vName, "page"),
		attr("requesting-user-name", vName, "eve"), attr("document-format", vMimeType, "application/postscript")), doc...))
	job := a.msg.get(tagJob, "job-id")
	if a.msg.code != stOK || job == nil {
		t.Fatalf("print: %04x %+v", a.msg.code, a.msg.attrs)
	}
	sum := sha256.Sum256(doc)
	e := r.events(t, 1)[0]
	if e.Operation != "Print-Job" || e.Bytes != int64(len(doc)) || e.SHA256 != hex.EncodeToString(sum[:]) ||
		e.JobName != "page" || e.User != "eve" || e.JobID == 0 || e.Format != "application/postscript" {
		t.Fatalf("event %+v", e)
	}
	files, _ := os.ReadDir(r.dir)
	if len(files) != 1 {
		t.Fatalf("files written: %v", files)
	}
	if logged, _ := os.ReadFile(r.log); bytes.Contains(logged, []byte("SECRET-MARKER")) {
		t.Fatal("document bytes in the log")
	}
}

func TestJobLifecycleAndOwners(t *testing.T) {
	r := start(t, nil)
	created := r.post(t, visitor, request1(0x0005, attr("job-name", vName, "two-step")))
	id, _ := created.msg.get(tagJob, "job-id").values[0].integer()
	byID := attribute{name: "job-id", values: ints(vInteger, id)}
	send := append(request1(0x0006, byID, attribute{name: "last-document", values: []value{boolValue(true)}}), []byte("body")...)

	// Another address sees neither the job nor its name.
	if got := r.post(t, "203.0.113.9", request1(0x0009, byID)); got.msg.code != stNotFound {
		t.Fatalf("other address read the job: %04x", got.msg.code)
	}
	if got := r.post(t, "203.0.113.9", request1(0x000a)); got.msg.get(tagJob, "job-id") != nil {
		t.Fatal("other address listed the job")
	}
	if got := r.post(t, visitor, send); got.msg.code != stOK {
		t.Fatalf("send-document: %04x", got.msg.code)
	}
	if got := r.post(t, visitor, send); got.msg.code != stNotPossible {
		t.Fatalf("second send-document: %04x", got.msg.code)
	}
	got := r.post(t, visitor, request1(0x0009, byID))
	if got.msg.code != stOK || got.msg.first("job-name") != "two-step" {
		t.Fatalf("job attributes: %04x %q", got.msg.code, got.msg.first("job-name"))
	}
	if listed := r.post(t, visitor, request1(0x000a)); listed.msg.get(tagJob, "job-id") == nil {
		t.Fatal("own job not listed")
	}
	if c := r.post(t, visitor, request1(0x0008, byID)); c.msg.code != stOK {
		t.Fatalf("cancel: %04x", c.msg.code)
	}
	if c := r.post(t, visitor, request1(0x0008, byID)); c.msg.code != stNotPossible {
		t.Fatalf("second cancel: %04x", c.msg.code)
	}
}

func TestRefusals(t *testing.T) {
	r := start(t, nil)
	for name, tc := range map[string]struct {
		body []byte
		want uint16
	}{
		"print-uri is not fetched": {request1(0x0003, attr("document-uri", vURI, "http://192.0.2.99/x")), stOperationNotSupport},
		"vendor operation":         {request1(0x4002), stOperationNotSupport},
		"unknown format":           {request1(0x0004, attr("document-format", vMimeType, "application/x-evil")), stFormatNotSupported},
		"validate":                 {request1(0x0004), stOK},
		"print without document":   {request1(0x0002), stBadRequest},
		"no attributes":            {[]byte{1, 1, 0, 0x0b, 0, 0, 0, 1, 3}, stBadRequest},
	} {
		if got := r.post(t, visitor, tc.body); got.msg.code != tc.want {
			t.Errorf("%s: %04x, want %04x", name, got.msg.code, tc.want)
		}
	}
	version := request1(0x000b)
	version[0] = 9
	if got := r.post(t, visitor, version); got.msg.code != stVersionNotSupported {
		t.Errorf("version: %04x", got.msg.code)
	}
}

func TestBrokenRequests(t *testing.T) {
	r := start(t, nil)
	long := binary.BigEndian.AppendUint16([]byte{2, 0, 0, 0x0b, 0, 0, 0, 1, 1, vText}, 0xffff)
	many := []byte{2, 0, 0, 0x0b, 0, 0, 0, 1, 1}
	for i := 0; i < 700; i++ {
		many = append(many, vKeyword, 0, 1, 'a', 0, 1, 'b')
	}
	endless := []byte{2, 0, 0, 0x0b, 0, 0, 0, 1, 1}
	for i := 0; i < 30000; i++ {
		endless = append(endless, vKeyword, 0, 0, 0, 1, 'b')
	}
	for name, body := range map[string][]byte{
		"empty": {}, "short header": {2, 0, 0}, "truncated": request1(0x000b)[:20], "length beyond the body": long,
		"value outside a group": {2, 0, 0, 0x0b, 0, 0, 0, 1, vText, 0, 1, 'a', 0, 1, 'b', 3},
		"too many attributes":   many, "attributes over the limit": endless,
		"open collection": {2, 0, 0, 0x0b, 0, 0, 0, 1, 1, vBeginColl, 0, 1, 'c', 0, 0, 3},
	} {
		got := r.post(t, visitor, body)
		if got.msg.code != stBadRequest {
			t.Errorf("%s: %04x", name, got.msg.code)
		}
	}
	for _, raw := range []string{
		"garbage\r\n\r\n", "POST /ipp/print HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
		"POST /ipp/print HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
		"GET /" + strings.Repeat("a", 8000) + " HTTP/1.1\r\n\r\n",
		"GET / HTTP/1.1\r\n" + strings.Repeat("A: "+strings.Repeat("b", 400)+"\r\n", 50) + "\r\n",
	} {
		c, br := r.dial(t, visitor)
		io.WriteString(c, raw)
		if got := read(t, br); got.status != 400 {
			t.Errorf("%.40q: %d", raw, got.status)
		}
	}
}

func TestSizeLimit(t *testing.T) {
	r := start(t, func(l *limits) { l.document = 4096 })
	// A declared length over the limit is refused before any of it is read.
	c, br := r.dial(t, visitor)
	io.WriteString(c, "POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nExpect: 100-continue\r\nContent-Length: 999999999\r\n\r\n")
	if got := read(t, br); got.status != 413 {
		t.Fatalf("declared: %d", got.status)
	}
	// A chunked body is cut off when it passes the limit.
	c, br = r.dial(t, visitor)
	body := append(request1(0x0002), bytes.Repeat([]byte("x"), 8000)...)
	io.WriteString(c, "POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nTransfer-Encoding: chunked\r\n\r\n")
	fmt.Fprintf(c, "%x\r\n%s\r\n0\r\n\r\n", len(body), body)
	if got := read(t, br); got.msg.code != stTooLarge {
		t.Fatalf("chunked: %04x", got.msg.code)
	}
	events := r.events(t, 2)
	if events[0].Event != "rejected" || events[1].Event != "rejected" {
		t.Fatalf("events %+v", events)
	}
}

func TestChunkedContinueAndKeepAlive(t *testing.T) {
	r := start(t, nil)
	c, br := r.dial(t, visitor)
	for i := 0; i < 3; i++ {
		body := request1(0x000b)
		io.WriteString(c, "POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n")
		if line, err := br.ReadString('\n'); err != nil || !strings.HasPrefix(line, "HTTP/1.1 100") {
			t.Fatalf("continue: %q %v", line, err)
		}
		br.ReadString('\n')
		fmt.Fprintf(c, "%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n", 5, body[:5], len(body)-5, body[5:])
		if got := read(t, br); got.msg.code != stOK {
			t.Fatalf("request %d: %04x", i, got.msg.code)
		}
	}
	events := r.events(t, 3)
	if events[0].Session != events[2].Session {
		t.Fatal("one connection, several sessions")
	}
}

func TestOtherRequestsAndSilentClients(t *testing.T) {
	r := start(t, func(l *limits) { l.idle = 100 * time.Millisecond })
	c, br := r.dial(t, visitor)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if got := read(t, br); got.status != 404 || got.header.Get("Server") != "" {
		t.Fatalf("GET: %d %v", got.status, got.header)
	}
	silent, _ := r.dial(t, visitor)
	if _, err := silent.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("silent connection stayed open: %v", err)
	}
	events := r.events(t, 2)
	if events[0].Event != "http_request" || events[0].Method != "GET" || events[1].Event != "connect" {
		t.Fatalf("events %+v", events)
	}
}

// One address must not be able to take every connection.
func TestPerSourceCap(t *testing.T) {
	r := start(t, func(l *limits) { l.perSource = 2; l.total = 2 * time.Second })
	for i := 0; i < 2; i++ {
		c, br := r.dial(t, visitor)
		body := request1(0x000b)
		fmt.Fprintf(c, "POST /ipp/print HTTP/1.1\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		read(t, br) // held open
	}
	third, _ := r.dial(t, visitor)
	if _, err := third.Read(make([]byte, 1)); err == nil {
		t.Fatal("third connection was not closed")
	}
	if got := r.post(t, "203.0.113.9", request1(0x000b)); got.msg.code != stOK {
		t.Fatal("another address was refused")
	}
}

func TestLoggedAttributesAreBounded(t *testing.T) {
	r := start(t, nil)
	extra := []attribute{attr("job-name", vName, "a\nb\x00"+strings.Repeat("z", 4000))}
	for i := 0; i < 100; i++ {
		extra = append(extra, attr(fmt.Sprintf("x-%d", i), vKeyword, "v"))
	}
	r.post(t, visitor, request1(0x0004, extra...))
	e := r.events(t, 1)[0]
	if len(e.Attributes) != maxLoggedAttributes || len(e.JobName) > maxNameLength || strings.ContainsAny(e.JobName, "\n\x00") {
		t.Fatalf("%d attributes, name %d long", len(e.Attributes), len(e.JobName))
	}
}

// Every slot held by a request that sends as much as one may keep, and then
// nothing of its document: the whole of it has to fit well inside the
// container's memory.
func TestHeldRequestsStayInMemoryBounds(t *testing.T) {
	const connections = 200
	s := start(t, func(l *limits) { l.perSource = connections })
	// As many values as are read at all, together as large as is allowed.
	many := attribute{name: "x", values: make([]value, maxValues-3)}
	for i := range many.values {
		many.values[i] = value{vKeyword, bytes.Repeat([]byte("a"), 58)}
	}
	body := request1(0x0002, many)
	head := fmt.Sprintf("POST /ipp/print HTTP/1.1\r\nHost: h\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\n\r\n", len(body)+1000)
	for range connections {
		c, err := net.Dial("tcp", s.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if _, err := c.Write(append([]byte(head), body...)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(time.Second)
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	t.Logf("%d held requests of %d bytes: heap %d MiB, stacks %d MiB", connections, len(body), stats.HeapAlloc>>20, stats.StackInuse>>20)
	if stats.HeapAlloc > 64<<20 {
		t.Fatalf("heap %d MiB", stats.HeapAlloc>>20)
	}
}

func TestEmptyValuesAreNotPiledUp(t *testing.T) {
	// Five bytes on the wire each: the size limit alone lets 13000 through.
	many := attribute{name: "x", values: make([]value, 13000)}
	for i := range many.values {
		many.values[i] = value{tag: vKeyword}
	}
	body := request1(0x000b, many)
	if len(body) > maxAttributeBytes+9 {
		t.Fatalf("test message too long: %d", len(body))
	}
	if _, err := readMessage(bytes.NewReader(body)); err == nil || !strings.Contains(err.Error(), "too many values") {
		t.Fatalf("got %v", err)
	}
}

// kept hands every accepted connection to the test as well.
type kept struct {
	net.Listener
	got chan net.Conn
}

func (k kept) Accept() (net.Conn, error) {
	c, err := k.Listener.Accept()
	if err == nil {
		k.got <- c
	}
	return c, err
}

func TestTheKernelKeepsLittleForOneConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	log := newLogger(filepath.Join(t.TempDir(), "p.json"), 0)
	got := make(chan net.Conn, 1)
	go newServer(defaultLimits(), log, newPrinter(7)).accept(kept{ln, got})
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Once it has answered, the connection is set up and still open.
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: printer\r\n\r\n")
	if _, err := c.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	raw, err := (<-got).(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	raw.Control(func(fd uintptr) {
		for name, option := range map[string]int{"unread": syscall.SO_RCVBUF, "unsent": syscall.SO_SNDBUF} {
			// The kernel reports twice what was asked for.
			if n, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, option); err != nil || n > 2*64<<10 {
				t.Errorf("%s: %d bytes, %v", name, n, err)
			}
		}
		// The size alone says little: an untouched socket starts small and the kernel lets it
		// grow to megabytes. SO_BUF_LOCK says which of the two sizes it may no longer change.
		const soBufLock, sendLocked, receiveLocked = 72, 1, 2
		if held, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, soBufLock); err != nil || held&(sendLocked|receiveLocked) != sendLocked|receiveLocked {
			t.Errorf("buffers not fixed: %d, %v", held, err)
		}
	})
}

func TestAConnectionThatTakesNoAnswersIsReset(t *testing.T) {
	r := start(t, func(l *limits) { l.answers, l.perSource = 500*time.Millisecond, 1 })
	c, br := r.dial(t, "192.0.2.66")
	c.(*net.TCPConn).SetReadBuffer(2048)
	body := request1(0x000b)
	one := fmt.Sprintf("POST /ipp/print HTTP/1.1\r\nHost: printer\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	// Few enough answers for the kernel to take them all, then no more sending and no reading.
	io.WriteString(c, strings.Repeat(one, 8))
	c.(*net.TCPConn).CloseWrite()
	events := r.events(t, 9)
	if last := events[len(events)-1]; last.Event != "aborted" || last.Reason != "answers not taken" {
		t.Fatalf("last event %q %q", last.Event, last.Reason)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := io.Copy(io.Discard, br); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("want a reset, got %v", err)
	}
	// The source's one place is free again.
	if got := r.post(t, "192.0.2.66", body); got.status != 200 {
		t.Fatalf("status %d", got.status)
	}
}
