package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const edgeToken = "abcdefghijklmnopqrstuvwxy"

func writeCert(t *testing.T, dir string, serial int64, mtime time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "*.t.example.test"},
		DNSNames: []string{"*.t.example.test"}, NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	for name, block := range map[string]*pem.Block{
		"tls.key": {Type: "PRIVATE KEY", Bytes: pkcs8}, "tls.crt": {Type: "CERTIFICATE", Bytes: der},
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

func startEdge(t *testing.T) (dir, plain, secure string, got *http.Header) {
	t.Helper()
	got = &http.Header{}
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = r.Header.Clone()
		got.Set("Host", r.Host)
		w.Header().Set("Server", "upstream/1.0")
		io.WriteString(w, "gif")
	}))
	t.Cleanup(router.Close)
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "zone"), []byte("t.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(router.URL)
	e, err := newEdge(dir, target)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := edgeListen("tcp4/127.0.0.1:0,tcp4/127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := e.server()
	go srv.Serve(e.listener(ls[0], false))
	go srv.Serve(e.listener(ls[1], true))
	t.Cleanup(func() { srv.Close() })
	return dir, ls[0].Addr().String(), ls[1].Addr().String(), got
}

func TestEdgeForwardsATokenNameWithTheRealAddress(t *testing.T) {
	_, plain, _, got := startEdge(t)
	req, _ := http.NewRequest("GET", "http://"+plain+"/a.png", nil)
	req.Host = edgeToken + ".t.example.test"
	req.Header.Set("CF-Connecting-IP", "203.0.113.9")
	req.Header.Set("CF-IPCountry", "XX")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	for _, name := range []string{"X-Real-IP", "True-Client-IP", "X-Client-Ip", "X-Forwarded-Client"} {
		req.Header.Set(name, "203.0.113.9")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "gif" || resp.Header.Get("Server") != "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("answer %q %v", body, resp.Header)
	}
	for name, want := range map[string]string{
		"Host": req.Host, "CF-Connecting-IP": "127.0.0.1", "X-Forwarded-For": "127.0.0.1", "CF-IPCountry": "",
		"X-Real-IP": "", "True-Client-IP": "", "X-Client-Ip": "", "X-Forwarded-Client": "", "X-Forwarded-Proto": "http",
	} {
		if got.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, got.Get(name), want)
		}
	}
}

func TestEdgeGivesOtherNamesNoAnswer(t *testing.T) {
	dir, plain, secure, _ := startEdge(t)
	writeCert(t, dir, 1, time.Now())
	for _, host := range []string{"192.0.2.10", "example.test", "t.example.test", "www.t.example.test", edgeToken + ".example.test", "a." + edgeToken + ".t.example.test"} {
		conn, err := net.Dial("tcp", plain)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if answer, _ := io.ReadAll(conn); len(answer) != 0 {
			t.Errorf("http %s: answered %q", host, answer)
		}
		conn.Close()
		tc, err := tls.Dial("tcp", secure, &tls.Config{InsecureSkipVerify: true, ServerName: host})
		if err == nil {
			tc.Close()
			t.Errorf("tls %s: got a certificate", host)
		}
	}
}

// answer sends raw bytes and returns everything that comes back.
func answer(t *testing.T, addr, send string) string {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	io.WriteString(conn, send)
	got, err := io.ReadAll(conn)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("%.30q: the connection stayed open", send)
	}
	return string(got)
}

func TestEdgeSaysNothingToWhatIsNotATokenRequest(t *testing.T) {
	dir, plain, secure, _ := startEdge(t)
	writeCert(t, dir, 1, time.Now())
	good := "Host: " + edgeToken + ".t.example.test\r\n"
	for _, send := range []string{
		"GET / HTTP/1.1\r\nHost: a b\r\n\r\n", "GET / HTTP/1.1\r\n\r\n", "GET / HTTP/9.9\r\n" + good + "\r\n",
		"nonsense\r\n\r\n", "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n", "GET / HTTP/1.1\r\nbad header\r\n\r\n",
		"GET / HTTP/1.1\r\nX: " + strings.Repeat("a", 32<<10) + "\r\n\r\n",
	} {
		if got := answer(t, plain, send); got != "" {
			t.Errorf("plain %.40q: %q", send, got)
		}
	}
	for _, send := range []string{"GET / HTTP/1.1\r\n" + good + "\r\n", "nonsense\r\n\r\n", "\x16\x03\x01\x00\x05hello"} {
		if got := answer(t, secure, send); got != "" {
			t.Errorf("tls %.40q: %q", send, got)
		}
	}
	// A real handshake for another name: not even an alert comes back.
	client, server := net.Pipe()
	go tls.Client(client, &tls.Config{ServerName: "www.example.test"}).Handshake()
	hello := make([]byte, 8<<10)
	n, _ := server.Read(hello)
	client.Close()
	if got := answer(t, secure, string(hello[:n])); n == 0 || got != "" {
		t.Errorf("other name (%d bytes): %q", n, got)
	}
}

func TestEdgeAnswersOneRequestPerConnection(t *testing.T) {
	_, plain, _, _ := startEdge(t)
	good := "GET /a HTTP/1.1\r\nHost: " + edgeToken + ".t.example.test\r\n\r\n"
	got := answer(t, plain, good+"GET / HTTP/1.1\r\nHost: a b\r\n\r\n")
	if strings.Count(got, "HTTP/1.1") != 1 || !strings.HasSuffix(got, "gif") {
		t.Fatalf("got %q", got)
	}
}

func TestEdgeWorksForEveryTLSClient(t *testing.T) {
	dir, _, secure, got := startEdge(t)
	writeCert(t, dir, 1, time.Now())
	for name, cfg := range map[string]*tls.Config{
		"1.2":         {MaxVersion: tls.VersionTLS12},
		"1.3":         {MinVersion: tls.VersionTLS13},
		"1.3 retried": {MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP521, tls.X25519}},
	} {
		cfg.InsecureSkipVerify, cfg.ServerName = true, edgeToken+".t.example.test"
		client := http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
		req, _ := http.NewRequest("POST", "https://"+secure+"/x", strings.NewReader("a=b"))
		req.Host = cfg.ServerName
		resp, err := client.Do(req)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "gif" || got.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("%s: %q %v", name, body, got)
		}
	}
}

func TestEdgeLimitsPerSourceAndInTotal(t *testing.T) {
	var l limiter
	now := time.Now()
	one := peerOf(&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1})
	for i := range edgeMaxPerPeer {
		if !l.take(one, now) {
			t.Fatalf("connection %d refused", i)
		}
	}
	if l.take(one, now) {
		t.Fatal("no limit on open connections")
	}
	for range edgeMaxPerPeer {
		l.release(one)
	}
	taken := edgeMaxPerPeer
	for l.take(one, now) {
		l.release(one)
		taken++
	}
	if taken != edgeBurst {
		t.Fatalf("%d new connections at once, want %d", taken, edgeBurst)
	}
	if !l.take(one, now.Add(2*time.Second)) {
		t.Fatal("the budget does not come back")
	}
	l.release(one)
	if a, b := peerOf(&net.TCPAddr{IP: net.ParseIP("2001:db8::1")}), peerOf(&net.TCPAddr{IP: net.ParseIP("2001:db8::ffff:2")}); a != b {
		t.Fatal("one IPv6 network counts as two sources")
	}
	total := 0
	for i := range edgeMaxOpen + 10 {
		if l.take(peerOf(&net.TCPAddr{IP: net.IPv4(198, 18, byte(i>>8), byte(i))}), now) {
			total++
		}
	}
	if total != edgeMaxOpen {
		t.Fatalf("%d open, want %d", total, edgeMaxOpen)
	}
	for i := range edgeMaxOpen {
		l.release(peerOf(&net.TCPAddr{IP: net.IPv4(198, 18, byte(i>>8), byte(i))}))
	}
	l.take(one, now.Add(5*time.Minute))
	if len(l.peers) != 1 || l.total != 1 {
		t.Fatalf("%d sources and %d connections remembered", len(l.peers), l.total)
	}
}

func TestEdgeLimitsAWholeIPv6Network(t *testing.T) {
	var l limiter
	now := time.Now()
	source := func(network, i int) netip.Prefix {
		return peerOf(&net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("2001:db8:%x:%x::1", network, i))})
	}
	open := 0
	for i := range 200 {
		if l.take(source(1, i), now) {
			open++
		}
	}
	if want := edgeMaxPerPeer * edgeWide; open != want {
		t.Fatalf("%d open from one /48, want %d", open, want)
	}
	if len(l.peers) != open+1 {
		t.Fatalf("%d sources remembered for %d connections", len(l.peers), open)
	}
	if !l.take(source(2, 0), now) {
		t.Fatal("one /48 shuts out another")
	}
	for i := range open {
		l.release(source(1, i))
	}
	for i := 200; l.take(source(1, i), now); i++ {
		l.release(source(1, i))
		open++
	}
	if want := edgeBurst * edgeWide; open != want {
		t.Fatalf("%d new connections at once from one /48, want %d", open, want)
	}
	if !l.take(source(1, 0), now.Add(time.Second)) {
		t.Fatal("the budget of the /48 does not come back")
	}
}

func TestEdgeRemembersALimitedNumberOfSources(t *testing.T) {
	var l limiter
	now := time.Now()
	held := peerOf(&net.TCPAddr{IP: net.ParseIP("2001:db8::1")})
	if !l.take(held, now) {
		t.Fatal("refused")
	}
	for i := range edgeMaxSources + 1000 {
		one := peerOf(&net.TCPAddr{IP: net.IPv4(10, byte(i>>16), byte(i>>8), byte(i))})
		if !l.take(one, now) {
			t.Fatalf("source %d refused: a full table shuts visitors out", i)
		}
		l.release(one)
		if len(l.peers) > edgeMaxSources {
			t.Fatalf("%d sources remembered", len(l.peers))
		}
	}
	l.release(held) // still there, because its connection was open
	if l.total != 0 {
		t.Fatalf("%d connections left", l.total)
	}
}

func TestEdgeGivesConnectionsBack(t *testing.T) {
	_, plain, _, _ := startEdge(t)
	for i := range edgeMaxPerPeer * 3 {
		if got := answer(t, plain, "GET /a HTTP/1.1\r\nHost: "+edgeToken+".t.example.test\r\n\r\n"); !strings.HasSuffix(got, "gif") {
			t.Fatalf("request %d: %q", i, got)
		}
	}
}

func TestEdgeTakesARenewedCertificateWithoutRestart(t *testing.T) {
	dir, _, secure, _ := startEdge(t)
	serial := func() string {
		conn, err := tls.Dial("tcp", secure, &tls.Config{InsecureSkipVerify: true, ServerName: edgeToken + ".t.example.test"})
		if err != nil {
			return "none"
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
	}
	if s := serial(); s != "none" {
		t.Fatalf("a certificate before there is one: %s", s)
	}
	now := time.Now()
	writeCert(t, dir, 1, now)
	first := serial()
	writeCert(t, dir, 2, now.Add(time.Minute))
	second := serial()
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join([]string{first, second, serial()}, " "); got != "1 2 2" {
		t.Fatalf("serials %s, want 1 2 2", got)
	}
}
