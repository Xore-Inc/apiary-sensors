package main

// The edge mode (`-edge`) runs on the VPS and is the public web address of the
// DNS token names (<token>.<zone>, #4861). Everything else on the VPS's ports 80
// and 443 is for Cloudflare only (vps/cloudflare-origin-guard.sh); a visitor who
// resolves a token name comes directly, and the firewall hands that connection
// to this listener instead of Traefik.
//
// It answers token names only. Any other name, or none, gets no answer at all:
// until a token name is seen, nothing the Go libraries write leaves the machine
// (gate), and the connection is closed. What it forwards carries the visitor's
// address in CF-Connecting-IP, the header the token server and snapshotHit
// read. Whatever the visitor sent under that or a similar name is dropped first.
//
// Each connection carries one request, so the limits on connections, per source
// and in total, also limit what reaches the router at home (limiter).
//
// EDGE_DIR holds `zone` (the token zone's name) and `tls.crt` and `tls.key`.
// The files are read again when they change, so a renewed certificate needs no
// restart. Without a certificate only HTTP works.

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	edgeMaxBody     = 1 << 20
	edgeMaxOpen     = 1024 // connections at once
	edgeMaxPerPeer  = 8    // and from one source: an IPv4 address or an IPv6 /64
	edgeBurst       = 60   // new connections a source may open at once,
	edgePerSecond   = 1.0  // and how fast it earns them back
	edgeMaxUpstream = 32   // connections to the router at home
)

// Headers in which a visitor could claim another address.
var addressHeaders = []string{"X-Real-Ip", "True-Client-Ip", "X-Client-Ip", "X-Cluster-Client-Ip", "Client-Ip", "X-Originating-Ip"}

func isAddressHeader(name string) bool {
	return strings.HasPrefix(name, "Cf-") || strings.HasPrefix(name, "X-Forwarded") || slices.Contains(addressHeaders, name)
}

type edge struct {
	files   *os.Root
	zone    string
	proxy   *httputil.ReverseProxy
	limiter limiter

	mu     sync.Mutex
	cert   *tls.Certificate
	loaded time.Time // tls.crt's mtime when cert was read
}

func newEdge(dir string, target *url.URL) (*edge, error) {
	files, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	raw, err := files.ReadFile("zone")
	if err != nil {
		return nil, err
	}
	zone := strings.ToLower(strings.TrimSpace(string(raw)))
	if !strings.Contains(zone, ".") {
		return nil, errors.New("the zone file holds no domain name")
	}
	e := &edge{files: files, zone: zone}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 30 * time.Second
	transport.MaxConnsPerHost = edgeMaxUpstream
	transport.MaxIdleConnsPerHost = edgeMaxUpstream
	e.proxy = &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.Host = p.In.Host
			for name := range p.Out.Header {
				if isAddressHeader(name) {
					p.Out.Header.Del(name)
				}
			}
			p.SetXForwarded()
			if p.In.Context().Value(connKey{}).(*gate).secure {
				p.Out.Header.Set("X-Forwarded-Proto", "https")
			}
			client, _, _ := net.SplitHostPort(p.In.RemoteAddr)
			p.Out.Header.Set("CF-Connecting-IP", client)
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Server")
			r.Header.Set("Cache-Control", "no-store")
			return nil
		},
		ErrorHandler: func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) },
		ErrorLog:     log.New(os.Stderr, "", 0),
	}
	return e, nil
}

// isTokenName reports whether host is exactly <token>.<zone>.
func (e *edge) isTokenName(host string) bool {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	label, zone, _ := strings.Cut(strings.ToLower(host), ".")
	return zone == e.zone && canarytokenRE.MatchString(label)
}

func (e *edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !e.isTokenName(r.Host) {
		panic(http.ErrAbortHandler) // closes the connection without an answer
	}
	r.Context().Value(connKey{}).(*gate).open.Store(true)
	r.Body = http.MaxBytesReader(w, r.Body, edgeMaxBody)
	e.proxy.ServeHTTP(w, r)
}

// hello decides about a TLS connection before anything is answered.
func (e *edge) hello(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	if !e.isTokenName(hello.ServerName) {
		return nil, errors.New("not a token name")
	}
	if _, err := e.certificate(nil); err != nil {
		return nil, err
	}
	hello.Conn.(*gate).open.Store(true)
	return nil, nil
}

func (e *edge) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	info, err := e.files.Stat("tls.crt")
	e.mu.Lock()
	defer e.mu.Unlock()
	if err == nil && !info.ModTime().Equal(e.loaded) {
		cert, err := e.loadPair()
		if err == nil {
			e.cert, e.loaded = &cert, info.ModTime()
		} else {
			// The pair may be half replaced: keep the old one, try again next time.
			log.Printf("certificate not loaded: %v", err)
		}
	}
	if e.cert == nil {
		return nil, errors.New("no certificate")
	}
	return e.cert, nil
}

func (e *edge) loadPair() (tls.Certificate, error) {
	crt, err := e.files.ReadFile("tls.crt")
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := e.files.ReadFile("tls.key")
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(crt, key)
}

type connKey struct{}

func (e *edge) server() *http.Server {
	srv := &http.Server{
		Handler:           e,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
		// Scanners would fill the log with failed handshakes.
		ErrorLog: log.New(discard{}, "", 0),
	}
	// One request per connection: the gate and the limits then hold for each request.
	srv.SetKeepAlivesEnabled(false)
	return srv
}

// gate is a connection that swallows what is written to it until it is opened.
type gate struct {
	net.Conn
	open   atomic.Bool
	secure bool
}

func (g *gate) Write(p []byte) (int, error) {
	if !g.open.Load() {
		return len(p), nil
	}
	return g.Conn.Write(p)
}

// CloseWrite lets http.Server end an answer without cutting it off.
func (g *gate) CloseWrite() error {
	if c, ok := g.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return nil
}

// edgeListener hands http.Server only connections within the limits, each
// behind a closed gate. With a TLS configuration the handshake runs on the first
// read, inside the server's own goroutine and time limit, behind a second gate.
type edgeListener struct {
	net.Listener
	limiter *limiter
	tls     *tls.Config
}

func (e *edge) listener(l net.Listener, secure bool) net.Listener {
	el := &edgeListener{Listener: l, limiter: &e.limiter}
	if secure {
		el.tls = &tls.Config{
			MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
			GetConfigForClient: e.hello, GetCertificate: e.certificate,
		}
	}
	return el
}

func (l *edgeListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer := peerOf(c.RemoteAddr())
		if !l.limiter.take(peer, time.Now()) {
			c.Close()
			continue
		}
		c = &countedConn{Conn: c, done: sync.OnceFunc(func() { l.limiter.release(peer) })}
		if l.tls != nil {
			return &gate{Conn: tls.Server(&gate{Conn: c}, l.tls), secure: true}, nil
		}
		return &gate{Conn: c}, nil
	}
}

type countedConn struct {
	net.Conn
	done func()
}

func (c *countedConn) Close() error {
	defer c.done()
	return c.Conn.Close()
}

func (c *countedConn) CloseWrite() error {
	if tcp, ok := c.Conn.(*net.TCPConn); ok {
		return tcp.CloseWrite()
	}
	return nil
}

// peerOf is what the limits count as one source.
func peerOf(a net.Addr) netip.Prefix {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Prefix{}
	}
	addr := ap.Addr().Unmap().WithZone("")
	bits := 64
	if addr.Is4() {
		bits = 32
	}
	p, _ := addr.Prefix(bits)
	return p
}

// limiter counts open connections and gives each source a budget of new ones.
type limiter struct {
	mu      sync.Mutex
	total   int
	peers   map[netip.Prefix]*peer
	swept   time.Time
	refused int
}

type peer struct {
	open   int
	budget float64
	seen   time.Time
}

func (l *limiter) take(key netip.Prefix, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) >= time.Minute {
		l.sweep(now)
	}
	p := l.peers[key]
	if p == nil {
		p = &peer{budget: edgeBurst, seen: now}
		l.peers[key] = p
	}
	p.budget = min(edgeBurst, p.budget+now.Sub(p.seen).Seconds()*edgePerSecond)
	p.seen = now
	if l.total >= edgeMaxOpen || p.open >= edgeMaxPerPeer || p.budget < 1 {
		l.refused++
		return false
	}
	p.budget--
	p.open++
	l.total++
	return true
}

func (l *limiter) release(key netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if p := l.peers[key]; p != nil {
		p.open--
	}
}

// sweep forgets sources whose budget is full again and says once a minute how
// much was refused.
func (l *limiter) sweep(now time.Time) {
	if l.peers == nil {
		l.peers = map[netip.Prefix]*peer{}
	}
	for key, p := range l.peers {
		if p.open == 0 && now.Sub(p.seen).Seconds()*edgePerSecond >= edgeBurst {
			delete(l.peers, key)
		}
	}
	if l.refused > 0 {
		log.Printf("over the limits: %d connections closed, %d open", l.refused, l.total)
	}
	l.refused, l.swept = 0, now
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// edgeListen opens the comma-separated `network/address` entries of an EDGE_*
// variable, for example "tcp6/[::]:80,tcp4/0.0.0.0:18480".
func edgeListen(spec string) ([]net.Listener, error) {
	var out []net.Listener
	for _, entry := range strings.Split(spec, ",") {
		network, address, _ := strings.Cut(entry, "/")
		l, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

func runEdge() error {
	target, err := url.Parse(getenv("ROUTER_URL", "http://10.8.0.2:19427"))
	if err != nil {
		return err
	}
	e, err := newEdge(getenv("EDGE_DIR", "/run/secrets/edge"), target)
	if err != nil {
		return err
	}
	plain, err := edgeListen(getenv("EDGE_HTTP", "tcp6/[::]:80,tcp4/0.0.0.0:18480"))
	if err != nil {
		return err
	}
	secure, err := edgeListen(getenv("EDGE_HTTPS", "tcp6/[::]:443,tcp4/0.0.0.0:18443"))
	if err != nil {
		return err
	}
	failed := make(chan error)
	srv := e.server()
	for _, l := range plain {
		go func() { failed <- srv.Serve(e.listener(l, false)) }()
	}
	for _, l := range secure {
		go func() { failed <- srv.Serve(e.listener(l, true)) }()
	}
	log.Printf("token edge: %d HTTP and %d HTTPS listeners", len(plain), len(secure))
	return <-failed
}
