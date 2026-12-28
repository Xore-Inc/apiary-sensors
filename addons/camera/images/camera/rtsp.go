// The RTSP side (RFC 2326), with media only inside the TCP connection: no UDP
// is ever sent, so no address can be made to receive what it did not ask for.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const methods = "OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, GET_PARAMETER, TEARDOWN"

type request struct {
	method, target string
	header         map[string]string
}

var errBad = errors.New("not an RTSP request")

func line(br *bufio.Reader) (string, error) {
	l, err := br.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			err = errBad
		}
		return "", err
	}
	return strings.TrimRight(string(l), "\r\n"), nil
}

func readRequest(br *bufio.Reader) (*request, error) {
	first, err := line(br)
	for err == nil && first == "" {
		first, err = line(br)
	}
	if err != nil {
		return nil, err
	}
	f := strings.Fields(first)
	if len(f) != 3 || !strings.HasPrefix(f[2], "RTSP/") {
		return nil, errBad
	}
	r := &request{method: f[0], target: f[1], header: map[string]string{}}
	for n := 0; ; n++ {
		l, err := line(br)
		if err != nil || n > 32 {
			return nil, errBad
		}
		if l == "" {
			break
		}
		if name, value, ok := strings.Cut(l, ":"); ok {
			r.header[strings.ToLower(name)] = strings.TrimSpace(value)
		}
	}
	if v := r.header["content-length"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 4096 {
			return nil, errBad
		}
		if _, err := br.Discard(n); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// connection is one RTSP client.
type connection struct {
	s       *server
	c       net.Conn
	base    event
	writing sync.Mutex // responses and media share the connection
	session string
	stop    chan string // why the running play is to end; nil without one
	done    chan struct{}
	reports int
	rmu     sync.Mutex
}

func (x *connection) send(b []byte) error {
	x.writing.Lock()
	defer x.writing.Unlock()
	x.c.SetWriteDeadline(time.Now().Add(x.s.limits.write))
	_, err := x.c.Write(b)
	return err
}

func (x *connection) respond(cseq string, code int, text string, headers []string, body string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "RTSP/1.0 %d %s\r\n", code, text)
	if _, err := strconv.ParseUint(cseq, 10, 32); err == nil {
		fmt.Fprintf(&b, "CSeq: %s\r\n", cseq)
	}
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"))
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	if body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n" + body)
	return x.send([]byte(b.String()))
}

// credentials copies what the client offered to sign in with.
func credentials(e *event, header string) {
	scheme, rest, _ := strings.Cut(header, " ")
	switch strings.ToLower(scheme) {
	case "basic":
		if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest)); err == nil {
			user, password, _ := strings.Cut(string(b), ":")
			e.AuthScheme, e.Username, e.Password = "basic", clean(user), clean(password)
		}
	case "digest":
		e.AuthScheme = "digest"
		if _, after, ok := strings.Cut(rest, `username="`); ok {
			user, _, _ := strings.Cut(after, `"`)
			e.Username = clean(user)
		}
	}
}

func (s *server) serveRTSP(c net.Conn) {
	defer c.Close()
	host, portText, _ := net.SplitHostPort(c.RemoteAddr().String())
	port, _ := strconv.Atoi(portText)
	x := &connection{s: s, c: c, base: event{SrcIP: host, SrcPort: port, Port: s.rtspPort, Session: randomHex(6)}}
	defer func() {
		x.halt("connection closed")
		if r := recover(); r != nil {
			e := x.base
			e.Event, e.Reason = "handler_panic", clean(fmt.Sprint(r))
			s.log.emit(e)
		}
	}()
	br := bufio.NewReaderSize(c, 4096)
	end := time.Now().Add(s.limits.lifetime)
	for n := 0; n < s.limits.requests && time.Now().Before(end); {
		wait := s.limits.idle
		if x.stop != nil {
			wait = s.limits.play + s.limits.idle
		}
		until := time.Now().Add(wait)
		if end.Before(until) {
			until = end
		}
		c.SetReadDeadline(until)
		first, err := br.Peek(1)
		if err == nil && first[0] == '$' {
			// What the client sends inside the connection: its RTCP reports.
			var head [4]byte
			if _, err = io.ReadFull(br, head[:]); err == nil {
				size := int(binary.BigEndian.Uint16(head[2:]))
				var packet []byte
				if size <= br.Size() {
					if packet, err = br.Peek(size); err == nil && size >= 8 && packet[0]>>6 == 2 && packet[1] == 201 {
						x.rmu.Lock()
						x.reports++
						x.rmu.Unlock()
					}
				}
				if err == nil {
					_, err = br.Discard(size)
				}
			}
			if err != nil {
				return
			}
			continue
		}
		var r *request
		if err == nil {
			r, err = readRequest(br)
		}
		if err != nil {
			if errors.Is(err, errBad) {
				e := x.base
				e.Event, e.Status = "bad_request", 400
				s.log.emit(e)
				x.respond("", 400, "Bad Request", nil, "")
			} else if n == 0 {
				if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() {
					e := x.base
					e.Event = "connect"
					s.log.emit(e)
				}
			}
			return
		}
		n++
		if !x.handle(r) {
			return
		}
	}
}

// handle answers one request and says whether the connection stays.
func (x *connection) handle(r *request) bool {
	e := x.base
	e.Method = clean(r.method)
	credentials(&e, r.header["authorization"])
	target := address(&e, r.target)
	e.UserAgent = headerText(&e, r.header["user-agent"])
	cseq := r.header["cseq"]
	answer := func(name string, code int, text string, headers []string, body string) bool {
		e.Event, e.Status, e.MediaSession = name, code, x.session
		x.s.log.emit(e)
		return x.respond(cseq, code, text, headers, body) == nil
	}
	path := target
	if u, err := url.Parse(target); err == nil && u.Scheme != "" {
		path = u.Path
		e.TicketSession = x.s.issuedTo(u.Query().Get("sid"))
	}
	// The stream, its one track, and the server itself; nothing else exists.
	known := path == "*" || path == "" || path == "/" || path == "/stream1" ||
		strings.HasPrefix(path, "/stream1/") || strings.Contains(target, "/stream1?")
	header := func(extra ...string) []string {
		if x.session != "" {
			extra = append(extra, "Session: "+x.session+";timeout=60")
		}
		return extra
	}
	// A session made on this connection is the only one it may use.
	mine := func() bool {
		id, _, _ := strings.Cut(r.header["session"], ";")
		return x.session != "" && id == x.session
	}
	switch r.method {
	case "OPTIONS":
		return answer("options", 200, "OK", header("Public: "+methods), "")
	case "DESCRIBE":
		if !known {
			return answer("describe", 404, "Stream Not Found", nil, "")
		}
		sdp := "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=Media Presentation\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n" +
			"a=control:*\r\nm=video 0 RTP/AVP 26\r\na=control:trackID=1\r\na=framerate:5\r\n"
		base, _, _ := strings.Cut(clean(r.target), "?")
		return answer("describe", 200, "OK",
			[]string{"Content-Type: application/sdp", "Content-Base: " + strings.TrimSuffix(base, "/") + "/"}, sdp)
	case "SETUP":
		e.Transport = clean(r.header["transport"])
		if !known {
			return answer("setup", 404, "Stream Not Found", nil, "")
		}
		if !strings.Contains(r.header["transport"], "RTP/AVP/TCP") {
			return answer("setup", 461, "Unsupported Transport", nil, "")
		}
		if x.session == "" {
			x.session = strings.ToUpper(randomHex(4))
		}
		return answer("setup", 200, "OK", header("Transport: RTP/AVP/TCP;unicast;interleaved=0-1"), "")
	case "PLAY":
		if !mine() {
			return answer("play", 454, "Session Not Found", nil, "")
		}
		if x.stop != nil {
			select {
			case <-x.done: // the last play ran out
				x.stop = nil
			default:
				return answer("play", 200, "OK", header(), "")
			}
		}
		if !x.s.streams.enter(x.base.SrcIP) {
			return answer("play", 453, "Not Enough Bandwidth", header(), "")
		}
		ok := answer("play", 200, "OK", header("Range: npt=0.000-"), "")
		if !ok {
			x.s.streams.leave(x.base.SrcIP)
			return false
		}
		x.stop, x.done = make(chan string, 1), make(chan struct{})
		go x.play(e, x.stop, x.done)
		return true
	case "PAUSE":
		if !mine() {
			return answer("pause", 454, "Session Not Found", nil, "")
		}
		x.halt("pause")
		return answer("pause", 200, "OK", header(), "")
	case "GET_PARAMETER":
		return answer("get_parameter", 200, "OK", header(), "")
	case "TEARDOWN":
		if !mine() {
			return answer("teardown", 454, "Session Not Found", nil, "")
		}
		x.halt("teardown")
		answer("teardown", 200, "OK", header(), "")
		return false
	}
	return answer("unsupported", 501, "Not Implemented", header("Public: "+methods), "")
}

// halt ends the running play and waits until it has said what it sent.
func (x *connection) halt(why string) {
	if x.stop == nil {
		return
	}
	select {
	case x.stop <- why:
	default:
	}
	<-x.done
	x.stop = nil
}

// play sends frames until it is stopped or a limit is reached, and then logs
// what was sent.
func (x *connection) play(e event, stop chan string, done chan struct{}) {
	defer close(done)
	defer x.s.streams.leave(x.base.SrcIP)
	start := time.Now()
	ssrc := binary.BigEndian.AppendUint32(nil, uint32(start.UnixNano()))
	seq, frames, sent, why := uint16(start.Nanosecond()), 0, int64(0), ""
	tick := time.NewTicker(frameEvery)
	defer tick.Stop()
	end := time.After(x.s.limits.play)
loop:
	for {
		select {
		case why = <-stop:
			break loop
		case <-end:
			why = "time limit"
			break loop
		case now := <-tick.C:
			f, err := x.s.camera.frame(now)
			if err != nil {
				why = "no picture"
				break loop
			}
			var out []byte
			stamp := uint32(now.Sub(start).Milliseconds() * 90)
			for i, part := range f.parts {
				marker := byte(26)
				if i == len(f.parts)-1 {
					marker |= 0x80
				}
				out = append(out, '$', 0)
				out = binary.BigEndian.AppendUint16(out, uint16(12+len(part)))
				out = append(out, 0x80, marker)
				out = binary.BigEndian.AppendUint16(out, seq)
				out = binary.BigEndian.AppendUint32(out, stamp)
				out = append(out, ssrc...)
				out = append(out, part...)
				seq++
			}
			if !x.s.spend(x.base.SrcIP, len(out)) {
				why = "daily media budget used up"
				break loop
			}
			if x.send(out) != nil {
				why = "not taken"
				x.c.Close() // half a packet may be out: the connection is spent
				break loop
			}
			frames, sent = frames+1, sent+int64(len(out))
		}
	}
	// A connection whose session ran out of media is closed by the client's
	// silence, or by the idle time limit.
	name := "media"
	if frames == 0 {
		name = "media_none" // a play that sent nothing is not counted as delivery
	}
	e.Event, e.Status, e.Reason, e.MediaSession = name, 0, why, x.session
	e.Frames, e.Bytes, e.Millis = frames, sent, time.Since(start).Milliseconds()
	x.rmu.Lock()
	e.ReceiverReports = x.reports
	x.rmu.Unlock()
	x.s.log.emit(e)
}
