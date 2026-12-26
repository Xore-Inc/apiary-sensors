package main

// The small part of HTTP/1.1 an IPP printer needs. Own code so that every
// size is limited before anything is stored, and so that the answers carry the
// few headers a printer sends and nothing else.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"
)

const (
	maxHeaderBytes = 16 << 10
	maxHeaderLines = 64
)

var (
	errBadRequest = errors.New("bad HTTP request")
	errBodyTooBig = errors.New("request body over the limit")
)

type request struct {
	method, target, proto string
	header                map[string]string
	length                int64 // -1 when chunked
}

// readLine reads one CRLF line from the reader's own buffer, so a line without
// an end can never grow past that buffer.
func readLine(br *bufio.Reader, budget *int) (string, error) {
	line, err := br.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", errBadRequest
		}
		return "", err
	}
	*budget -= len(line)
	if *budget < 0 {
		return "", errBadRequest
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// readRequest reads the request line and the headers. io.EOF means the client
// closed without sending anything.
func readRequest(br *bufio.Reader) (*request, error) {
	budget := maxHeaderBytes
	line, err := readLine(br, &budget)
	if err != nil {
		if budget == maxHeaderBytes && br.Buffered() > 0 {
			return nil, errBadRequest
		}
		return nil, err
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") {
		return nil, errBadRequest
	}
	r := &request{method: parts[0], target: parts[1], proto: parts[2], header: map[string]string{}}
	for n := 0; ; n++ {
		line, err = readLine(br, &budget)
		if err != nil {
			return nil, errBadRequest
		}
		if line == "" {
			break
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok || n >= maxHeaderLines {
			return nil, errBadRequest
		}
		name = strings.ToLower(name)
		val = strings.TrimSpace(val)
		if old, seen := r.header[name]; seen && name == "content-length" && old != val {
			return nil, errBadRequest
		}
		r.header[name] = val
	}
	if strings.EqualFold(r.header["transfer-encoding"], "chunked") {
		r.length = -1
	} else if v := r.header["content-length"]; v != "" {
		// Digits only: ParseInt would take "+5".
		n, err := strconv.ParseUint(v, 10, 63)
		if err != nil {
			return nil, errBadRequest
		}
		r.length = int64(n)
	}
	return r, nil
}

// body returns a reader over at most limit bytes of the request body. A
// longer body ends in errBodyTooBig.
func (r *request) body(br *bufio.Reader, limit int64) io.Reader {
	if r.length >= 0 {
		return &limited{r: &exact{r: br, left: r.length}, left: limit}
	}
	return &limited{r: &chunked{br: br, r: httputil.NewChunkedReader(br)}, left: limit}
}

// exact reads a body of a declared length; an early end is an error.
type exact struct {
	r    io.Reader
	left int64
}

func (e *exact) Read(p []byte) (int, error) {
	if e.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > e.left {
		p = p[:e.left]
	}
	n, err := e.r.Read(p)
	e.left -= int64(n)
	if err == io.EOF && e.left > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// chunked consumes the empty line (and any trailers) after the last chunk, so
// the connection can carry the next request.
type chunked struct {
	br   *bufio.Reader
	r    io.Reader
	done bool
}

func (c *chunked) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.EOF
	}
	n, err := c.r.Read(p)
	if err == io.EOF {
		c.done = true
		budget := maxHeaderBytes
		for {
			line, lerr := readLine(c.br, &budget)
			if lerr != nil {
				return n, io.ErrUnexpectedEOF
			}
			if line == "" {
				break
			}
		}
	}
	return n, err
}

type limited struct {
	r    io.Reader
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	if l.left < 0 {
		return 0, errBodyTooBig
	}
	if int64(len(p)) > l.left+1 {
		p = p[:l.left+1]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	if l.left < 0 {
		return n, errBodyTooBig
	}
	return n, err
}

// writeResponse sends one response in a fixed header order.
func writeResponse(w io.Writer, status, contentType string, body []byte, closing bool) error {
	head := fmt.Sprintf("HTTP/1.1 %s\r\nDate: %s\r\n", status, time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"))
	if contentType != "" {
		head += "Content-Type: " + contentType + "\r\n"
	}
	head += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	if closing {
		head += "Connection: close\r\n"
	}
	_, err := w.Write(append([]byte(head+"\r\n"), body...))
	return err
}
