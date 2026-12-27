// The message format of RFC 7252, as far as this device needs it.
package main

import (
	"encoding/binary"
	"errors"
	"strings"
)

// Message types (RFC 7252 section 3).
const (
	typeCON = iota
	typeNON
	typeACK
	typeRST
)

// Codes, as class<<5 | detail.
const (
	codeEmpty            = 0
	codeGET              = 1
	codePOST             = 2
	codePUT              = 3
	codeDELETE           = 4
	codeContent          = 2<<5 | 5
	codeBadRequest       = 4 << 5
	codeBadOption        = 4<<5 | 2
	codeNotFound         = 4<<5 | 4
	codeMethodNotAllowed = 4<<5 | 5
	codeNotAcceptable    = 4<<5 | 6
	codeNoProxy          = 5<<5 | 5
)

// Option numbers (RFC 7252 section 5.10, RFC 7641, RFC 7959).
const (
	optIfMatch       = 1
	optURIHost       = 3
	optETag          = 4
	optIfNoneMatch   = 5
	optURIPort       = 7
	optURIPath       = 11
	optContentFormat = 12
	optURIQuery      = 15
	optAccept        = 17
	optBlock2        = 23
	optBlock1        = 27
	optProxyURI      = 35
	optProxyScheme   = 39
)

const formatLinks = 40 // application/link-format

type message struct {
	kind    byte
	code    byte
	id      uint16
	token   []byte
	path    []string
	query   []string
	host    string
	proxy   string
	accept  int // -1 when not named
	block2  int // block number asked for, 0 without the option
	unknown int // the first critical option not understood, or 0
	payload []byte
}

var (
	errNotCoAP = errors.New("not a CoAP version 1 message")
	errFormat  = errors.New("message format error")
)

// parse reads one datagram. With errFormat the header fields of the result are
// filled, so that a confirmable message can be reset.
func parse(b []byte) (message, error) {
	m := message{accept: -1}
	if len(b) < 4 || b[0]>>6 != 1 {
		return m, errNotCoAP
	}
	m.kind = b[0] >> 4 & 3
	tkl := int(b[0] & 15)
	m.code = b[1]
	m.id = binary.BigEndian.Uint16(b[2:4])
	b = b[4:]
	if tkl > 8 || tkl > len(b) || (m.code == codeEmpty && (tkl > 0 || len(b) > 0)) {
		return m, errFormat
	}
	m.token, b = b[:tkl], b[tkl:]
	number := 0
	for len(b) > 0 {
		if b[0] == 0xff {
			if len(b) == 1 {
				return m, errFormat
			}
			m.payload = b[1:]
			break
		}
		delta, length := int(b[0]>>4), int(b[0]&15)
		b = b[1:]
		var ok bool
		if delta, b, ok = extended(delta, b); !ok {
			return m, errFormat
		}
		if length, b, ok = extended(length, b); !ok || length > len(b) {
			return m, errFormat
		}
		number += delta
		value := b[:length]
		b = b[length:]
		switch number {
		case optURIPath:
			m.path = append(m.path, string(value))
		case optURIQuery:
			m.query = append(m.query, string(value))
		case optURIHost:
			m.host = string(value)
		case optAccept:
			m.accept = uintValue(value)
		case optBlock2:
			m.block2 = uintValue(value) >> 4
		case optProxyURI, optProxyScheme:
			m.proxy = string(value)
		case optIfMatch, optETag, optIfNoneMatch, optURIPort, optContentFormat, optBlock1:
		default:
			// An odd number is critical (section 5.4.1); an even one is ignored.
			if number%2 == 1 && m.unknown == 0 {
				m.unknown = number
			}
		}
	}
	return m, nil
}

// extended resolves the 13 and 14 forms of an option's delta or length.
func extended(v int, b []byte) (int, []byte, bool) {
	switch {
	case v == 13 && len(b) >= 1:
		return int(b[0]) + 13, b[1:], true
	case v == 14 && len(b) >= 2:
		return int(binary.BigEndian.Uint16(b)) + 269, b[2:], true
	case v >= 13:
		return 0, b, false
	}
	return v, b, true
}

func uintValue(b []byte) int {
	n := 0
	for i := 0; i < len(b) && i < 4; i++ {
		n = n<<8 | int(b[i])
	}
	return n
}

func (m message) uri() string { return "/" + strings.Join(m.path, "/") }

// encode writes a reply. format < 0 leaves the Content-Format option out.
func encode(kind, code byte, id uint16, token []byte, format int, payload []byte) []byte {
	out := []byte{1<<6 | kind<<4 | byte(len(token)), code, byte(id >> 8), byte(id)}
	out = append(out, token...)
	if format >= 0 { // delta 12, one byte of value
		out = append(out, optContentFormat<<4|1, byte(format))
	}
	if len(payload) > 0 {
		out = append(append(out, 0xff), payload...)
	}
	return out
}
