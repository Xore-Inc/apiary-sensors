// camera is a network camera decoy (APIARY-4480): ONVIF device and media
// services over HTTP, and one RTSP stream over TCP of a picture it draws
// itself. It logs one JSON line for every operation and one for what each play
// sent. It controls nothing, stores nothing and contacts nobody.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	_ "time/tzdata" // the clock in the picture is local time; the image has no zone files
)

type limits struct {
	connections, perSource int           // open connections of one service
	streams, streamsEach   int           // plays at once
	requests               int           // RTSP requests on one connection
	idle, play             time.Duration // waiting for a request; longest play
	lifetime               time.Duration // of one RTSP connection, whatever it sends
	write                  time.Duration // for the other side to take a packet
	dailyBytes             int64         // media sent in one day, all sources
	sourceBytes            int64         // of those, to one source
}

func defaultLimits() limits {
	return limits{connections: 64, perSource: 8, streams: 8, streamsEach: 2, requests: 200,
		idle: time.Minute, play: 2 * time.Minute, lifetime: 10 * time.Minute, write: 5 * time.Second, dailyBytes: 2 << 30, sourceBytes: 128 << 20}
}

type server struct {
	limits   limits
	log      *logger
	camera   *camera
	streams  *gate
	rtspPort int // what visitors reach, not what the process listens on
	httpPort int
	fallback string // the host named in addresses when a request names none

	mu      sync.Mutex
	day     int
	spent   int64
	used    map[string]int64 // of it, by source
	snaps   *limiter
	tickets map[string]string // handed out in a stream address -> ONVIF session
}

func newServer(l limits, log *logger) *server {
	return &server{limits: l, log: log, camera: newCamera(), streams: newGate(l.streams, l.streamsEach),
		rtspPort: 554, httpPort: 8899, fallback: "10.20.4.37", tickets: map[string]string{},
		used: map[string]int64{}, snaps: newLimiter(5, 0.2, 30, 5)}
}

// maxSpenders bounds the table of sources; the day's total bounds the rest.
const maxSpenders = 4096

// spend takes n bytes of the day's media for one address, or says that there
// are none left for it. One source cannot use up the day for the others.
func (s *server) spend(address string, n int) bool {
	key := sourceKey(address)
	s.mu.Lock()
	defer s.mu.Unlock()
	if day := time.Now().UTC().YearDay(); day != s.day {
		s.day, s.spent = day, 0
		clear(s.used)
	}
	if _, ok := s.used[key]; !ok && len(s.used) >= maxSpenders {
		key = "" // who comes after the table is full: one share for all of them
	}
	if s.spent+int64(n) > s.limits.dailyBytes || s.used[key]+int64(n) > s.limits.sourceBytes {
		return false
	}
	s.used[key] += int64(n)
	s.spent += int64(n)
	return true
}

const maxTickets = 4096

func (s *server) issue(session string) string {
	t := randomHex(8)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tickets) >= maxTickets {
		for old := range s.tickets {
			delete(s.tickets, old)
			break
		}
	}
	s.tickets[t] = session
	return t
}

func (s *server) issuedTo(ticket string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tickets[ticket]
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// limited lets a listener hold a bounded number of connections, and of those a
// bounded number from one source.
type limited struct {
	net.Listener
	gate   *gate
	places *places
	log    *logger
	port   int // what visitors reach
}

func (l limited) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// A small send buffer: a reader that does not keep up is noticed in
	// seconds, and holds little memory until then.
	under := c
	if p, ok := c.(*proxyConn); ok {
		under = p.Conn
	}
	if t, ok := under.(*net.TCPConn); ok {
		t.SetWriteBuffer(64 << 10)
	}
	return &counted{Conn: c, gate: l.gate, places: l.places, log: l.log, port: l.port}, nil
}

// counted takes its place on the first read or address question, which comes
// from the connection's own goroutine: only then is the PROXY header read.
type counted struct {
	net.Conn
	gate          *gate
	places        *places
	last          atomic.Int64 // when bytes went either way
	log           *logger
	port          int
	once, closing sync.Once
	address       string
	in            bool
}

func (c *counted) admit() {
	c.once.Do(func() {
		address, portText, _ := net.SplitHostPort(c.Conn.RemoteAddr().String())
		c.address = address
		port, _ := strconv.Atoi(portText)
		c.last.Store(time.Now().UnixNano())
		if c.in = c.gate.enter(c.address); !c.in && c.gate.crowded(c.address) {
			// All places are taken: the one that is quiet longest is given up.
			if old := c.places.quietest(time.Now()); old != nil {
				old.Close()
				c.log.emit(event{SrcIP: old.address, Port: c.port, Event: "given_up", Reason: "quiet longest while all places were taken"})
				c.in = c.gate.enter(c.address)
			}
		}
		if c.in {
			c.places.set(c, true)
		} else {
			c.log.emit(event{SrcIP: c.address, SrcPort: port, Port: c.port, Session: randomHex(6), Event: "rejected", Reason: "too many connections"})
			c.Conn.Close()
		}
	})
}

func (c *counted) RemoteAddr() net.Addr { c.admit(); return c.Conn.RemoteAddr() }

func (c *counted) Read(b []byte) (int, error) {
	c.admit()
	n, err := c.Conn.Read(b)
	c.last.Store(time.Now().UnixNano())
	return n, err
}

func (c *counted) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.last.Store(time.Now().UnixNano())
	return n, err
}

func (c *counted) Close() error {
	c.once.Do(func() {})
	c.closing.Do(func() {
		if c.in {
			c.places.set(c, false)
			c.gate.leave(c.address)
		}
	})
	return c.Conn.Close()
}

func (s *server) listen(addr string, port int, proxy bool) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if proxy {
		ln = &proxyListener{ln}
	}
	return limited{ln, newGate(s.limits.connections, s.limits.perSource), &places{in: map[*counted]bool{}}, s.log, port}, nil
}

func (s *server) accept(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			fmt.Fprintf(os.Stderr, "camera: accept: %v\n", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go s.serveRTSP(c)
	}
}

type sessionKey struct{}

// connectionSession names one HTTP connection, as the RTSP side does.
func (s *server) connectionSession(r *http.Request) string {
	id, _ := r.Context().Value(sessionKey{}).(string)
	return id
}

func (s *server) web() *http.Server {
	return &http.Server{Handler: s, ErrorLog: log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, sessionKey{}, randomHex(6))
		}, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10}
}

func getenv(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

func number(name string, fallback int) int {
	if n, err := strconv.Atoi(getenv(name, "")); err == nil && n > 0 {
		return n
	}
	return fallback
}

func main() {
	rtsp, web := getenv("LISTEN_RTSP", ":8554"), getenv("LISTEN_HTTP", ":8899")
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		for _, addr := range []string{rtsp, web} {
			_, port, _ := net.SplitHostPort(addr)
			c, err := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second)
			if err != nil {
				os.Exit(1)
			}
			c.Close()
		}
		return
	}
	// The image has no shell, so the wait for honeypot-init's marker happens here.
	if marker := getenv("LOG_INIT_MARKER", "/markers/log-init.done"); marker != "none" {
		for {
			if _, err := os.Stat(marker); err == nil {
				break
			}
			time.Sleep(3 * time.Second)
		}
	}
	log := newLogger(os.Getenv("LOG_PATH"))
	s := newServer(defaultLimits(), log)
	s.rtspPort, s.httpPort = number("PUBLIC_RTSP_PORT", 554), number("PUBLIC_HTTP_PORT", 8899)
	proxy := os.Getenv("PROXY_PROTOCOL") == "1"
	media, err := s.listen(rtsp, s.rtspPort, proxy)
	if err != nil {
		panic(err)
	}
	services, err := s.listen(web, s.httpPort, proxy)
	if err != nil {
		panic(err)
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		tick := time.Tick(time.Minute)
		for {
			select {
			case <-tick:
				log.flush()
			case <-stop:
				log.flush()
				os.Exit(0)
			}
		}
	}()
	go s.accept(media)
	panic(s.web().Serve(services))
}
