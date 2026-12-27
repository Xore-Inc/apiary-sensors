package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// event is one line of the sensor's log: one per exchange.
type event struct {
	Time         string         `json:"time"`
	Sensor       string         `json:"sensor"`
	Persona      string         `json:"persona_id"`
	Site         string         `json:"site_id"`
	Asset        string         `json:"asset_id"`
	Organization string         `json:"organization"`
	SrcIP        string         `json:"src_ip,omitempty"`
	SrcPort      int            `json:"src_port"`
	Port         int            `json:"port"`
	Proto        string         `json:"proto"`
	Session      string         `json:"session,omitempty"`
	Event        string         `json:"event"`
	Method       string         `json:"method,omitempty"`
	Path         string         `json:"path,omitempty"`
	Query        string         `json:"query,omitempty"`
	Host         string         `json:"uri_host,omitempty"`
	ProxyURI     string         `json:"proxy_uri,omitempty"`
	Type         string         `json:"message_type,omitempty"`
	MessageID    int            `json:"message_id,omitempty"`
	Token        string         `json:"token,omitempty"`
	Response     string         `json:"response,omitempty"`
	ReqBytes     int            `json:"req_bytes,omitempty"`
	RespBytes    int            `json:"resp_bytes,omitempty"`
	BodyBytes    int            `json:"body_bytes,omitempty"`
	BodySHA256   string         `json:"body_sha256,omitempty"`
	RepeatOf     string         `json:"repeat_of,omitempty"` // the event a duplicate repeats
	Suppressed   map[string]int `json:"suppressed,omitempty"`
	Reason       string         `json:"reason,omitempty"`
	source       string         // whose share of the log this line takes
}

// maxBytes a file, keep files set aside: together the most the folder holds.
const (
	maxBytes = 32 << 20
	keep     = 8
)

// logger appends to one file of the log folder. Lines above the limits are
// counted by kind and written as one summary a minute.
type logger struct {
	mu      sync.Mutex
	out     io.Writer
	root    *os.Root // the log folder; nil when there is none
	file    *os.File
	name    string
	size    int64
	lines   *limiter
	counted map[string]int
}

func newLogger(path string) *logger {
	l := &logger{out: os.Stdout, lines: newLimiter(60, 1, 600, 20), counted: map[string]int{}}
	if path == "" {
		return l
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		fmt.Fprintf(os.Stderr, "coap: log folder unavailable, stdout only: %v\n", err)
		return l
	}
	l.root, l.name = root, filepath.Base(path)
	l.open()
	return l
}

func (l *logger) open() {
	f, err := l.root.OpenFile(l.name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		fmt.Fprintf(os.Stderr, "coap: log file unavailable, stdout only: %v\n", err)
		l.file = nil
		return
	}
	l.file, l.size = f, 0
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	}
}

// rotate renames a full file aside with a timestamp, removes the oldest beyond
// keep and opens a new one.
func (l *logger) rotate() {
	l.file.Close()
	stamp := l.name + "." + time.Now().UTC().Format("20060102-150405.000000000")
	l.root.Rename(l.name, stamp)
	if aside, err := fs.Glob(l.root.FS(), l.name+".*"); err == nil {
		sort.Strings(aside) // by their timestamps
		for _, name := range aside[:max(0, len(aside)-keep)] {
			l.root.Remove(name)
		}
	}
	l.open()
}

func (l *logger) emit(e event) {
	if !l.lines.allow(e.source, time.Now()) {
		l.mu.Lock()
		l.counted[e.Event]++
		l.mu.Unlock()
		return
	}
	l.write(e)
}

// flush writes what was counted instead of written.
func (l *logger) flush() {
	l.mu.Lock()
	counted := l.counted
	l.counted = map[string]int{}
	l.mu.Unlock()
	if len(counted) > 0 {
		l.write(event{Event: "flood", Suppressed: counted, Reason: "events above the limits, counted only"})
	}
}

// clean makes a visitor's text safe to show, and short.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '\ufffd' {
			return '.'
		}
		return r
	}, strings.ToValidUTF8(s, "."))
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "")
	}
	return s
}

func (l *logger) write(e event) {
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	e.Sensor = "coap"
	e.Persona = "meridian-legacy"
	e.Site = "meridian-hamburg-dc1"
	e.Asset = "env-sensor-01"
	e.Organization = "Meridian Retail Systems Ltd."
	e.Port, e.Proto = 5683, "udp"
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(e)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.out.Write(b.Bytes())
	if l.file != nil && l.size >= maxBytes {
		l.rotate()
	}
	if l.file != nil {
		n, _ := l.file.Write(b.Bytes())
		l.size += int64(n)
	}
}
