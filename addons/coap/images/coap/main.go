// coap answers CoAP (RFC 7252) on UDP 5683 as a small room sensor and logs one
// JSON line for every exchange. It changes, stores, fetches and contacts
// nothing, and it never sends more bytes than the datagram it answers had.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// exchangeLifetime is how long a message ID stands for one exchange (RFC 7252
// section 4.8.2); seenSize bounds what is remembered for it.
const (
	exchangeLifetime = 247 * time.Second
	seenSize         = 4096
)

type exchange struct {
	from netip.AddrPort
	id   uint16
}

type answered struct {
	at      time.Time
	request [sha256.Size]byte
	reply   []byte
	event   string
}

type server struct {
	device  device
	log     *logger
	replies *limiter
	send    func([]byte, netip.AddrPort) error
	peer    netip.Addr // the relay, behind which a source is told apart by its port
	now     func() time.Time
	secret  [16]byte
	nextID  uint16

	seen  map[exchange]answered
	order []exchange // oldest first
}

func newServer(log *logger, send func([]byte, netip.AddrPort) error) *server {
	s := &server{log: log, send: send, now: time.Now, seen: map[exchange]answered{},
		replies: newLimiter(20, 5, 100, 50)}
	rand.Read(s.secret[:])
	s.device = newDevice(binary.BigEndian.Uint32(s.secret[:]))
	s.nextID = binary.BigEndian.Uint16(s.secret[4:])
	return s
}

// reply is the one place that sends. A UDP source address can be forged, so a
// reply larger than its request is never sent, whoever asks.
func (s *server) reply(out []byte, to netip.AddrPort, request int) (sent bool, why string) {
	if len(out) == 0 {
		return false, ""
	}
	if len(out) > request {
		return false, "reply larger than the request"
	}
	if !s.replies.allow(s.source(to), s.now()) {
		return false, "rate limit"
	}
	if err := s.send(out, to); err != nil {
		return false, "not sent"
	}
	return true, ""
}

// source is what one share of replies and log lines belongs to: an address,
// or a /64 of IPv6, which one customer holds. Behind the relay every visitor
// has the relay's address, and its port is all that tells them apart.
func (s *server) source(a netip.AddrPort) string {
	switch ip := a.Addr(); {
	case ip == s.peer:
		return a.String()
	case ip.Is6():
		p, _ := ip.Prefix(64)
		return p.String()
	default:
		return ip.String()
	}
}

func (s *server) session(from netip.AddrPort) string {
	sum := sha256.Sum256(append(s.secret[:], from.String()...))
	return hex.EncodeToString(sum[:6])
}

func (s *server) remember(k exchange, a answered) {
	if _, known := s.seen[k]; !known {
		for len(s.order) >= seenSize {
			delete(s.seen, s.order[0])
			s.order = s.order[1:]
		}
		s.order = append(s.order, k)
	}
	s.seen[k] = a
}

var methods = map[byte]string{codeGET: "GET", codePOST: "POST", codePUT: "PUT", codeDELETE: "DELETE", 5: "FETCH", 6: "PATCH", 7: "iPATCH"}
var types = []string{"CON", "NON", "ACK", "RST"}

func codeName(c byte) string { return fmt.Sprintf("%d.%02d", c>>5, c&31) }

// handle takes one datagram. It is called from the one receive loop.
func (s *server) handle(datagram []byte, from netip.AddrPort) {
	// A forged source can name a broadcast or other special address; one reply
	// to it would reach many hosts.
	if a := from.Addr(); from.Port() == 0 || !(a.IsGlobalUnicast() || a.IsLoopback()) {
		return
	}
	// With a relay named, only it and the health check are heard: every visitor
	// comes through it, and no other source, forged or not, gets a reply.
	if s.peer.IsValid() && from.Addr() != s.peer && !from.Addr().IsLoopback() {
		return
	}
	// The health check is answered outside the limits, so that a flood cannot
	// make the service look dead. Nothing from outside arrives from loopback.
	if from.Addr().IsLoopback() && len(datagram) == 4 && string(datagram[:2]) == "\x40\x00" {
		_ = s.send(encode(typeRST, codeEmpty, binary.BigEndian.Uint16(datagram[2:]), nil, -1, nil), from)
		return
	}
	e := event{SrcIP: from.Addr().String(), SrcPort: int(from.Port()), Session: s.session(from), ReqBytes: len(datagram), source: s.source(from)}
	m, err := parse(datagram)
	if errors.Is(err, errNotCoAP) {
		e.Event = "not_coap"
		s.log.emit(e)
		return
	}
	e.Type, e.MessageID, e.Token = types[m.kind], int(m.id), hex.EncodeToString(m.token)
	// Acknowledgements, resets and responses are never answered: two servers
	// that answer each other's answers would not stop.
	request := m.code != codeEmpty && m.code>>5 == 0 && (m.kind == typeCON || m.kind == typeNON)
	reset := func() []byte {
		if m.kind != typeCON {
			return nil
		}
		return encode(typeRST, codeEmpty, m.id, nil, -1, nil)
	}
	send := func(out []byte) {
		sent, why := s.reply(out, from, len(datagram))
		if sent {
			e.RespBytes = len(out)
		} else if why != "" {
			e.Reason = why
		}
		s.log.emit(e)
	}
	switch {
	case err != nil:
		e.Event = "malformed"
		send(reset())
		return
	case m.code == codeEmpty && m.kind == typeCON: // a ping (section 4.3)
		e.Event = "ping"
		send(reset())
		return
	case !request:
		e.Event = "unexpected"
		s.log.emit(e)
		return
	}

	e.Method = methods[m.code]
	if e.Method == "" {
		e.Method = codeName(m.code)
	}
	e.Path, e.Query = clean(m.uri()), clean(strings.Join(m.query, "&"))
	e.Host, e.ProxyURI = clean(m.host), clean(m.proxy)
	if len(m.payload) > 0 {
		sum := sha256.Sum256(m.payload)
		e.BodyBytes, e.BodySHA256 = len(m.payload), hex.EncodeToString(sum[:])
	}

	key, digest := exchange{from, m.id}, sha256.Sum256(datagram)
	if old, ok := s.seen[key]; ok && old.request == digest && s.now().Sub(old.at) < exchangeLifetime {
		// The same datagram again: the same reply again, and no new observation.
		e.Event, e.RepeatOf = "duplicate", old.event
		send(old.reply)
		return
	}

	var code byte
	var payload []byte
	format := -1
	path := e.Path
	switch {
	case m.proxy != "":
		e.Event, code = "proxy_attempt", codeNoProxy
	case m.unknown != 0:
		e.Event, code = "bad_option", codeBadOption
	case path == "/.well-known/core" && m.code == codeGET:
		e.Event, code, format, payload = "discovery", codeContent, formatLinks, []byte(resources)
	case len(m.path) == 1 && (m.path[0] == "temp" || m.path[0] == "hum"):
		switch value, _ := s.device.read(m.path[0], s.now()); {
		case m.code != codeGET:
			e.Event, code = "write_attempt", codeMethodNotAllowed
		case m.accept > 0:
			e.Event, code = "read_refused", codeNotAcceptable
		default:
			e.Event, code, payload = "read", codeContent, []byte(value)
		}
	case path == "/.well-known/core":
		e.Event, code = "write_attempt", codeMethodNotAllowed
	default:
		e.Event, code = "not_found", codeNotFound
	}
	if code == codeContent && m.block2 > 0 { // everything fits the first block
		code, format, payload = codeBadRequest, -1, nil
	}
	kind, id := byte(typeACK), m.id
	if m.kind == typeNON {
		kind, id = typeNON, s.nextID
		s.nextID++
	}
	// An unknown critical option in a message that wants no confirmation is
	// passed over without a reply (section 5.4.1).
	var out []byte
	if code != codeBadOption || m.kind == typeCON {
		out = encode(kind, code, id, m.token, format, payload)
		e.Response = codeName(code)
	}
	s.remember(key, answered{s.now(), digest, out, e.Event})
	send(out)
}

func getenv(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

// healthcheck pings the server over loopback and waits for the reset.
func healthcheck(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	c, err := net.Dial("udp", "127.0.0.1:"+port)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{0x40, 0, 0, 1}); err != nil {
		return err
	}
	reply := make([]byte, 16)
	n, err := c.Read(reply)
	if err != nil || n != 4 || reply[0] != 0x70 {
		return fmt.Errorf("no reset: %d bytes, %v", n, err)
	}
	return nil
}

func main() {
	addr := getenv("LISTEN_ADDR", ":5683")
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		if err := healthcheck(addr); err != nil {
			os.Exit(1)
		}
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
	udp, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		panic(err)
	}
	conn, err := net.ListenUDP("udp", udp)
	if err != nil {
		panic(err)
	}
	log := newLogger(os.Getenv("LOG_PATH"))
	s := newServer(log, func(b []byte, to netip.AddrPort) error {
		_, err := conn.WriteToUDPAddrPort(b, to)
		return err
	})
	s.peer, _ = netip.ParseAddr(os.Getenv("RELAY_PEER"))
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
	// One datagram at a time: the work for each is small, and nothing grows
	// with the number of senders. A datagram beyond the buffer is cut, which
	// only makes the size allowed for its reply smaller.
	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			fmt.Fprintf(os.Stderr, "coap: read: %v\n", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.emit(event{Event: "handler_panic", Reason: clean(fmt.Sprint(r))})
				}
			}()
			s.handle(buf[:n], netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
		}()
	}
}
