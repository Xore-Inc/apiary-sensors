// ipp-printer answers IPP (RFC 8010, RFC 8011) on TCP 631 as the office
// printer the PJL service on 9100 describes, and logs one JSON line for every
// operation asked of it. It stores no document and contacts nobody.
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type limits struct {
	document          int64         // bytes of one request body
	clients           int           // connections at once
	perSource         int           // of those, from one address
	requests          int           // requests on one connection
	idle, body, total time.Duration // waiting for a request, reading one, whole connection
	answers           time.Duration // for the other side to take what it was sent
}

func defaultLimits() limits {
	return limits{document: 32 << 20, clients: 200, perSource: 8, requests: 40,
		idle: 30 * time.Second, body: 60 * time.Second, total: 3 * time.Minute, answers: 10 * time.Second}
}

type server struct {
	limits  limits
	log     *logger
	printer *printer

	mu      sync.Mutex
	sources map[string]int
}

func newServer(l limits, log *logger, p *printer) *server {
	return &server{limits: l, log: log, printer: p, sources: map[string]int{}}
}

func (s *server) enter(address string) bool {
	source := sourceKey(address)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sources[source] >= s.limits.perSource {
		return false
	}
	s.sources[source]++
	return true
}

func (s *server) leave(address string) {
	source := sourceKey(address)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sources[source]--; s.sources[source] <= 0 {
		delete(s.sources, source)
	}
}

func sessionID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *server) serve(c net.Conn) {
	defer c.Close()
	// Reads the PROXY header where the relay sends one.
	host, portText, _ := net.SplitHostPort(c.RemoteAddr().String())
	port, _ := strconv.Atoi(portText)
	base := event{SrcIP: host, SrcPort: port, Session: sessionID()}
	defer func() {
		if r := recover(); r != nil {
			e := base
			e.Event, e.Reason = "handler_panic", clip(fmt.Sprint(r))
			s.log.emit(e)
		}
	}()
	if !s.enter(host) {
		e := base
		e.Event, e.Reason = "rejected", "too many connections from one address"
		s.log.emit(e)
		return
	}
	defer s.leave(host)
	if t := socket(c); t != nil {
		t.SetWriteBuffer(sendBuffer)
		t.SetReadBuffer(receiveBuffer)
	}
	// Before the source's count is given back: the connection counts while its answers are kept.
	defer func() {
		if !taken(c, s.limits.answers) {
			e := base
			e.Event, e.Reason = "aborted", "answers not taken"
			s.log.emit(e)
		}
	}()

	end := time.Now().Add(s.limits.total)
	within := func(d time.Duration) time.Time {
		if t := time.Now().Add(d); t.Before(end) {
			return t
		}
		return end
	}
	br := bufio.NewReaderSize(c, 4096)
	for n := 0; n < s.limits.requests; n++ {
		c.SetDeadline(within(s.limits.idle))
		req, err := readRequest(br)
		if err != nil {
			e := base
			switch {
			case errors.Is(err, errBadRequest):
				e.Event, e.HTTPStatus = "bad_request", 400
				writeResponse(c, "400 Bad Request", "", nil, true)
			case n == 0:
				// The health check opens and closes a loopback socket.
				if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
					return
				}
				e.Event = "connect"
			default:
				return
			}
			s.log.emit(e)
			return
		}
		c.SetDeadline(within(s.limits.body))
		if !s.request(c, br, req, base) {
			return
		}
	}
}

// request answers one HTTP request and says whether the connection stays.
func (s *server) request(c net.Conn, br *bufio.Reader, req *request, e event) bool {
	e.Method = clip(clean(req.method))
	e.Path = clip(clean(req.target))
	e.Host = clip(clean(req.header["host"]))
	e.UserAgent = clip(clean(req.header["user-agent"]))
	keep := req.proto == "HTTP/1.1" && !strings.EqualFold(req.header["connection"], "close")
	answer := func(code int, status, contentType string, body []byte, stay bool) bool {
		e.HTTPStatus = code
		err := writeResponse(c, status, contentType, body, !stay)
		if err != nil {
			// A request without a reply: its outcome is unknown, so none is claimed.
			e.Event, e.Reason, e.HTTPStatus, e.Status = "aborted", "reply not sent", 0, ""
		}
		s.log.emit(e)
		return stay && err == nil
	}

	isIPP := req.method == "POST" && strings.HasPrefix(strings.ToLower(req.header["content-type"]), "application/ipp")
	switch req.target {
	case "/", "/ipp", uriPath:
	default:
		isIPP = false
	}
	if !isIPP {
		e.Event = "http_request"
		// A body we do not want would be read as the next request.
		return answer(404, "404 Not Found", "", nil, keep && req.length == 0)
	}
	if req.length > s.limits.document {
		e.Event, e.Reason, e.Bytes = "rejected", "request body over the limit", req.length
		return answer(413, "413 Request Entity Too Large", "", nil, false)
	}
	if strings.EqualFold(req.header["expect"], "100-continue") {
		if _, err := io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return false
		}
	}

	body := req.body(br, s.limits.document)
	m, err := readMessage(body)
	var size int64
	digest := sha256.New()
	if err == nil {
		// Whatever follows the attributes is the document: counted, hashed, gone.
		size, err = io.Copy(digest, body)
	}
	if m != nil {
		describe(&e, m)
	}
	if size > 0 {
		e.Bytes, e.SHA256 = size, hex.EncodeToString(digest.Sum(nil))
	}
	e.Event = "ipp_request"
	reply := func(status uint16, groups []group, stay bool) bool {
		out := &message{major: 1, minor: 1, code: status}
		if m != nil {
			out.requestID = m.requestID
			// The reply names a version the printer has: 1.0, 1.1 or 2.0.
			switch m.major {
			case 1:
				out.minor = min(m.minor, 1)
			case 2:
				out.major, out.minor = 2, 0
			}
		}
		e.Status = statusName(status)
		return answer(200, "200 OK", "application/ipp", out.encode(groups), stay)
	}
	switch {
	case errors.Is(err, errBodyTooBig):
		e.Event, e.Reason = "rejected", "request body over the limit"
		return reply(stTooLarge, []group{operationAttributes()}, false)
	case errors.Is(err, errMalformed):
		e.Event, e.Reason = "ipp_malformed", clip(err.Error())
		return reply(stBadRequest, []group{operationAttributes()}, false)
	case err != nil:
		e.Event, e.Reason = "aborted", "request body ended early"
		s.log.emit(e)
		return false
	}
	o := s.printer.handle(m, e.SrcIP, req.header["host"], size)
	e.JobID = o.jobID
	return reply(o.status, o.groups, keep)
}

func statusName(code uint16) string {
	if n, ok := statusNames[code]; ok {
		return n
	}
	if code == 0x040d {
		return "client-error-charset-not-supported"
	}
	return fmt.Sprintf("status_0x%04x", code)
}

const (
	maxLoggedAttributes = 64
	maxLoggedValue      = 256
)

// describe copies what the request says into the event: the named fields, and
// every attribute as one "name=value" entry, all bounded.
func describe(e *event, m *message) {
	e.Operation = operationName(m.code)
	e.OperationID = int(m.code)
	e.Version = fmt.Sprintf("%d.%d", m.major, m.minor)
	e.RequestID = int64(m.requestID)
	e.PrinterURI = clip(m.first("printer-uri"))
	e.User = clip(m.first("requesting-user-name"))
	e.JobName = clip(m.first("job-name"))
	e.DocumentName = clip(m.first("document-name"))
	e.Format = clip(m.first("document-format"))
	e.DocumentURI = clip(m.first("document-uri"))
	for _, a := range m.attrs {
		if len(e.Attributes) == maxLoggedAttributes {
			break
		}
		parts := []string{}
		for _, v := range a.values {
			if len(parts) == 16 {
				break
			}
			parts = append(parts, v.String())
		}
		entry := clean(a.name) + "=" + strings.Join(parts, ",")
		if len(entry) > maxLoggedValue {
			entry = strings.ToValidUTF8(entry[:maxLoggedValue], "")
		}
		e.Attributes = append(e.Attributes, entry)
	}
}

func (s *server) accept(ln net.Listener) {
	slots := make(chan struct{}, s.limits.clients)
	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			fmt.Fprintf(os.Stderr, "ipp-printer: accept: %v\n", err)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.serve(c)
			}()
		default:
			c.Close()
		}
	}
}

func getenv(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := getenv("LISTEN_ADDR", ":631")
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		_, port, _ := net.SplitHostPort(addr)
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second)
		if err != nil {
			os.Exit(1)
		}
		c.Close()
		return
	}
	// The image has no shell, so the wait for honeypot-init's marker (#128)
	// happens here.
	if marker := getenv("LOG_INIT_MARKER", "/markers/log-init.done"); marker != "none" {
		for {
			if _, err := os.Stat(marker); err == nil {
				break
			}
			time.Sleep(3 * time.Second)
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	if os.Getenv("PROXY_PROTOCOL") == "1" {
		ln = &proxyListener{ln}
	}
	maxLog, err := strconv.ParseInt(getenv("LOG_MAX_BYTES", "67108864"), 10, 64)
	if err != nil {
		maxLog = 64 << 20
	}
	var seed [4]byte
	rand.Read(seed[:])
	log := newLogger(os.Getenv("LOG_PATH"), maxLog)
	p := newPrinter(binary.BigEndian.Uint32(seed[:]))
	p.uuid = deviceUUID(log.root) // the log folder is the one place it can write
	p.keepJobNumbers(log.root)
	// Summaries go out every minute, and what is still pending at a stop.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		tick := time.Tick(floodInterval)
		for {
			select {
			case <-tick:
				log.flush(false)
			case <-stop:
				log.flush(true)
				os.Exit(0)
			}
		}
	}()
	s := newServer(defaultLimits(), log, p)
	s.accept(ln)
}
