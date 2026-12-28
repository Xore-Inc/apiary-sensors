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

// event is one line of the sensor's log.
type event struct {
	Time         string `json:"time"`
	Sensor       string `json:"sensor"`
	Persona      string `json:"persona_id"`
	Site         string `json:"site_id"`
	Asset        string `json:"asset_id"`
	Organization string `json:"organization"`
	SrcIP        string `json:"src_ip,omitempty"`
	SrcPort      int    `json:"src_port"`
	Port         int    `json:"port"`
	Proto        string `json:"proto"`
	Session      string `json:"session,omitempty"` // one connection
	Event        string `json:"event"`
	Method       string `json:"method,omitempty"`
	Path         string `json:"path,omitempty"`
	Operation    string `json:"operation,omitempty"`
	Profile      string `json:"profile,omitempty"`
	Status       int    `json:"status,omitempty"`
	UserAgent    string `json:"user_agent,omitempty"`
	Host         string `json:"host_header,omitempty"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
	AuthScheme   string `json:"auth_scheme,omitempty"`
	Transport    string `json:"transport,omitempty"`
	MediaSession string `json:"media_session,omitempty"`
	// TicketSession is the ONVIF connection that was handed the address this
	// request used. Set only for an address this decoy issued.
	TicketSession string `json:"ticket_session,omitempty"`
	// What a play sent. Sent is not seen: only ReceiverReports says anything
	// about the other side.
	Frames          int            `json:"frames_sent,omitempty"`
	Bytes           int64          `json:"media_bytes,omitempty"`
	Millis          int64          `json:"duration_ms,omitempty"`
	ReceiverReports int            `json:"receiver_reports,omitempty"`
	Suppressed      map[string]int `json:"suppressed,omitempty"`
	Reason          string         `json:"reason,omitempty"`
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
	l := &logger{out: os.Stdout, lines: newLimiter(100, 2, 1000, 20), counted: map[string]int{}}
	l.lines.first = 20
	if path == "" {
		return l
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		fmt.Fprintf(os.Stderr, "camera: log folder unavailable, stdout only: %v\n", err)
		return l
	}
	l.root, l.name = root, filepath.Base(path)
	l.open()
	return l
}

func (l *logger) open() {
	f, err := l.root.OpenFile(l.name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		fmt.Fprintf(os.Stderr, "camera: log file unavailable, stdout only: %v\n", err)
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
	if !l.lines.allow(sourceKey(e.SrcIP), time.Now()) {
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
	e.Sensor = "camera"
	e.Persona = "meridian-legacy"
	e.Site = "meridian-hamburg-dc1"
	e.Asset = "cam-dock-02"
	e.Organization = "Meridian Retail Systems Ltd."
	e.Proto = "tcp"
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
