package main

// The IPP message encoding (RFC 8010) and the few names of RFC 8011 this
// printer needs. Written from the two RFCs.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Delimiter tags (RFC 8010 section 3.5.1).
const (
	tagOperation = 0x01
	tagJob       = 0x02
	tagEnd       = 0x03
	tagPrinter   = 0x04
	tagUnsupport = 0x05
)

// Value tags (RFC 8010 section 3.5.2).
const (
	vUnsupported = 0x10
	vUnknown     = 0x12
	vNoValue     = 0x13
	vInteger     = 0x21
	vBoolean     = 0x22
	vEnum        = 0x23
	vOctetString = 0x30
	vDateTime    = 0x31
	vResolution  = 0x32
	vRange       = 0x33
	vBeginColl   = 0x34
	vTextLang    = 0x35
	vNameLang    = 0x36
	vEndColl     = 0x37
	vText        = 0x41
	vName        = 0x42
	vKeyword     = 0x44
	vURI         = 0x45
	vURIScheme   = 0x46
	vCharset     = 0x47
	vLanguage    = 0x48
	vMimeType    = 0x49
	vMemberName  = 0x4a
)

// Operation ids (RFC 8011 section 5.4.15) and the ones later documents add.
var operationNames = map[uint16]string{
	0x0002: "Print-Job", 0x0003: "Print-URI", 0x0004: "Validate-Job",
	0x0005: "Create-Job", 0x0006: "Send-Document", 0x0007: "Send-URI",
	0x0008: "Cancel-Job", 0x0009: "Get-Job-Attributes", 0x000a: "Get-Jobs",
	0x000b: "Get-Printer-Attributes", 0x000c: "Hold-Job", 0x000d: "Release-Job",
	0x000e: "Restart-Job", 0x0010: "Pause-Printer", 0x0011: "Resume-Printer",
	0x0012: "Purge-Jobs", 0x0013: "Set-Printer-Attributes", 0x0014: "Set-Job-Attributes",
	0x0015: "Get-Printer-Supported-Values", 0x0016: "Create-Printer-Subscriptions",
	0x0039: "Cancel-My-Jobs", 0x003b: "Close-Job", 0x003c: "Identify-Printer",
	0x4001: "CUPS-Get-Default", 0x4002: "CUPS-Get-Printers",
	0x4003: "CUPS-Add-Modify-Printer", 0x4004: "CUPS-Delete-Printer",
	0x4005: "CUPS-Get-Classes", 0x400b: "CUPS-Get-Devices", 0x400c: "CUPS-Get-PPDs",
	0x4027: "CUPS-Get-Document",
}

func operationName(id uint16) string {
	if n, ok := operationNames[id]; ok {
		return n
	}
	return fmt.Sprintf("operation_0x%04x", id)
}

// Status codes (RFC 8011 appendix B).
const (
	stOK                  uint16 = 0x0000
	stOKIgnored           uint16 = 0x0001
	stNotSupported        uint16 = 0x040b
	stBadRequest          uint16 = 0x0400
	stNotPossible         uint16 = 0x0404
	stNotFound            uint16 = 0x0406
	stTooLarge            uint16 = 0x0408
	stFormatNotSupported  uint16 = 0x040a
	stOperationNotSupport uint16 = 0x0501
	stVersionNotSupported uint16 = 0x0503
)

var statusNames = map[uint16]string{
	stOK: "successful-ok", stBadRequest: "client-error-bad-request",
	stOKIgnored:    "successful-ok-ignored-or-substituted-attributes",
	stNotSupported: "client-error-attributes-or-values-not-supported",
	stNotPossible:  "client-error-not-possible", stNotFound: "client-error-not-found",
	stTooLarge:            "client-error-request-entity-too-large",
	stFormatNotSupported:  "client-error-document-format-not-supported",
	stOperationNotSupport: "server-error-operation-not-supported",
	stVersionNotSupported: "server-error-version-not-supported",
}

// Bounds on what a request may make the server hold in memory.
const (
	maxAttributeBytes = 64 << 10
	maxAttributes     = 512
	// A kept value costs far more than the five bytes an empty one takes on
	// the wire, so their number is bounded as well as their size.
	maxValues = 1024
)

var errMalformed = errors.New("malformed IPP message")

type value struct {
	tag  byte
	data []byte
}

type attribute struct {
	group  byte
	name   string
	values []value
}

type message struct {
	major, minor byte
	code         uint16 // operation id in a request, status code in a response
	requestID    uint32
	attrs        []attribute
}

// readMessage reads the header and the attribute groups up to the
// end-of-attributes tag. Whatever follows is document data and stays unread.
func readMessage(r io.Reader) (*message, error) {
	var head [8]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, fmt.Errorf("%w: header: %v", errMalformed, err)
	}
	m := &message{
		major: head[0], minor: head[1],
		code:      binary.BigEndian.Uint16(head[2:4]),
		requestID: binary.BigEndian.Uint32(head[4:8]),
	}
	budget := maxAttributeBytes
	// Tags and lengths are read here and thrown away; only names and values
	// get memory of their own.
	var scratch [2]byte
	read := func(b []byte) error {
		if len(b) > budget {
			return fmt.Errorf("%w: attributes too long", errMalformed)
		}
		budget -= len(b)
		if _, err := io.ReadFull(r, b); err != nil {
			return fmt.Errorf("%w: truncated", errMalformed)
		}
		return nil
	}
	field := func() ([]byte, error) {
		if err := read(scratch[:2]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(scratch[:2]))
		if n > budget {
			return nil, fmt.Errorf("%w: attributes too long", errMalformed)
		}
		b := make([]byte, n)
		return b, read(b)
	}
	var group byte
	depth, values := 0, 0
	for {
		if err := read(scratch[:1]); err != nil {
			return m, err
		}
		tag := scratch[0]
		if tag < 0x10 {
			if depth != 0 {
				return m, fmt.Errorf("%w: unterminated collection", errMalformed)
			}
			if tag == tagEnd {
				return m, nil
			}
			group = tag
			continue
		}
		name, err := field()
		if err != nil {
			return m, err
		}
		data, err := field()
		if err != nil {
			return m, err
		}
		if group == 0 {
			return m, fmt.Errorf("%w: value outside a group", errMalformed)
		}
		if values++; values > maxValues {
			return m, fmt.Errorf("%w: too many values", errMalformed)
		}
		// Members of a collection are kept as further values of the
		// collection's attribute; nothing here needs their structure.
		if depth > 0 {
			switch tag {
			case vBeginColl:
				depth++
			case vEndColl:
				depth--
			default:
				last := &m.attrs[len(m.attrs)-1]
				last.values = append(last.values, value{tag, data})
			}
			continue
		}
		if len(name) == 0 {
			if len(m.attrs) == 0 || m.attrs[len(m.attrs)-1].group != group {
				return m, fmt.Errorf("%w: value without a name", errMalformed)
			}
			last := &m.attrs[len(m.attrs)-1]
			last.values = append(last.values, value{tag, data})
		} else {
			if len(m.attrs) >= maxAttributes {
				return m, fmt.Errorf("%w: too many attributes", errMalformed)
			}
			m.attrs = append(m.attrs, attribute{group: group, name: string(name), values: []value{{tag, data}}})
		}
		if tag == vBeginColl {
			depth = 1
		}
	}
}

// get returns the first attribute of that name in the group.
func (m *message) get(group byte, name string) *attribute {
	for i := range m.attrs {
		if m.attrs[i].group == group && m.attrs[i].name == name {
			return &m.attrs[i]
		}
	}
	return nil
}

// first returns an attribute's first value from any group as text.
func (m *message) first(name string) string {
	for i := range m.attrs {
		if m.attrs[i].name == name {
			return m.attrs[i].values[0].String()
		}
	}
	return ""
}

func (v value) integer() (int, bool) {
	if (v.tag == vInteger || v.tag == vEnum) && len(v.data) == 4 {
		return int(int32(binary.BigEndian.Uint32(v.data))), true
	}
	return 0, false
}

// String renders a value for the event log and for matching.
func (v value) String() string {
	switch v.tag {
	case vInteger, vEnum:
		if n, ok := v.integer(); ok {
			return strconv.Itoa(n)
		}
	case vBoolean:
		if len(v.data) == 1 {
			return strconv.FormatBool(v.data[0] != 0)
		}
	case vRange:
		if len(v.data) == 8 {
			return fmt.Sprintf("%d-%d", binary.BigEndian.Uint32(v.data[:4]), binary.BigEndian.Uint32(v.data[4:]))
		}
	case vResolution:
		if len(v.data) == 9 {
			return fmt.Sprintf("%dx%d/%d", binary.BigEndian.Uint32(v.data[:4]), binary.BigEndian.Uint32(v.data[4:8]), v.data[8])
		}
	case vTextLang, vNameLang:
		// language length, language, text length, text
		if len(v.data) >= 4 {
			l := int(binary.BigEndian.Uint16(v.data[:2]))
			if 2+l+2 <= len(v.data) {
				return clean(string(v.data[2+l+2:]))
			}
		}
	case vNoValue:
		return ""
	}
	return clean(string(v.data))
}

// clean makes attacker bytes safe for a log line: valid UTF-8, no control
// characters other than space.
func clean(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '\uFFFD'
		}
		return r
	}, s)
}

// --- encoding ---

func intValue(tag byte, n int) value {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(n))
	return value{tag, b}
}

func boolValue(b bool) value {
	if b {
		return value{vBoolean, []byte{1}}
	}
	return value{vBoolean, []byte{0}}
}

func rangeValue(lo, hi int) value {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b, uint32(lo))
	binary.BigEndian.PutUint32(b[4:], uint32(hi))
	return value{vRange, b}
}

func dpiValue(dpi int) value {
	b := make([]byte, 9)
	binary.BigEndian.PutUint32(b, uint32(dpi))
	binary.BigEndian.PutUint32(b[4:], uint32(dpi))
	b[8] = 3 // dots per inch
	return value{vResolution, b}
}

func dateTimeValue(t time.Time) value {
	_, off := t.Zone()
	sign := byte('+')
	if off < 0 {
		sign, off = '-', -off
	}
	b := []byte{byte(t.Year() >> 8), byte(t.Year()), byte(t.Month()), byte(t.Day()),
		byte(t.Hour()), byte(t.Minute()), byte(t.Second()), byte(t.Nanosecond() / 1e8),
		sign, byte(off / 3600), byte(off % 3600 / 60)}
	return value{vDateTime, b}
}

func texts(tag byte, s ...string) []value {
	out := make([]value, len(s))
	for i, v := range s {
		out[i] = value{tag, []byte(v)}
	}
	return out
}

func ints(tag byte, n ...int) []value {
	out := make([]value, len(n))
	for i, v := range n {
		out[i] = intValue(tag, v)
	}
	return out
}

type group struct {
	tag   byte
	attrs []attribute
}

func (m *message) encode(groups []group) []byte {
	var b bytes.Buffer
	b.Write([]byte{m.major, m.minor})
	binary.Write(&b, binary.BigEndian, m.code)
	binary.Write(&b, binary.BigEndian, m.requestID)
	field := func(data []byte) {
		if len(data) > 0xffff {
			data = data[:0xffff]
		}
		binary.Write(&b, binary.BigEndian, uint16(len(data)))
		b.Write(data)
	}
	for _, g := range groups {
		b.WriteByte(g.tag)
		for _, a := range g.attrs {
			for i, v := range a.values {
				b.WriteByte(v.tag)
				if i == 0 {
					field([]byte(a.name))
				} else {
					field(nil)
				}
				field(v.data)
			}
		}
	}
	b.WriteByte(tagEnd)
	return b.Bytes()
}
