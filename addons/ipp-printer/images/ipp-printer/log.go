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

// event is one line of the sensor's log: one per operation a client asked for,
// and one for a connection that asked for nothing.
type event struct {
	Time         string   `json:"time"`
	Sensor       string   `json:"sensor"`
	Persona      string   `json:"persona_id"`
	Site         string   `json:"site_id"`
	Asset        string   `json:"asset_id"`
	Organization string   `json:"organization"`
	SrcIP        string   `json:"src_ip,omitempty"`
	SrcNet       string   `json:"src_net,omitempty"`
	LastSrcIP    string   `json:"last_src_ip,omitempty"` // of a network, in a summary
	SrcPort      int      `json:"src_port"`
	Port         int      `json:"port"`
	Session      string   `json:"session"`
	Event        string   `json:"event"`
	Method       string   `json:"method,omitempty"`
	Path         string   `json:"path,omitempty"`
	Host         string   `json:"host_header,omitempty"`
	UserAgent    string   `json:"user_agent,omitempty"`
	HTTPStatus   int      `json:"http_status,omitempty"`
	Suppressed   int      `json:"suppressed,omitempty"`
	Operations   []string `json:"suppressed_operations,omitempty"`
	Documents    []string `json:"suppressed_documents,omitempty"`
	Checksums    []string `json:"suppressed_checksums,omitempty"`
	Printed      []string `json:"suppressed_print_operations,omitempty"`
	Operation    string   `json:"operation,omitempty"`
	OperationID  int      `json:"operation_id,omitempty"`
	Version      string   `json:"ipp_version,omitempty"`
	RequestID    int64    `json:"request_id,omitempty"`
	Status       string   `json:"ipp_status,omitempty"`
	PrinterURI   string   `json:"printer_uri,omitempty"`
	User         string   `json:"requesting_user_name,omitempty"`
	JobName      string   `json:"job_name,omitempty"`
	JobID        int      `json:"job_id,omitempty"`
	DocumentName string   `json:"document_name,omitempty"`
	Format       string   `json:"document_format,omitempty"`
	DocumentURI  string   `json:"document_uri,omitempty"`
	Bytes        int64    `json:"document_bytes,omitempty"`
	SHA256       string   `json:"document_sha256,omitempty"`
	Attributes   []string `json:"attributes,omitempty"`
	Shortened    bool     `json:"attributes_shortened,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

// logger appends to one file of the log folder. Everything it opens stays
// inside that folder.
type logger struct {
	mu     sync.Mutex
	out    io.Writer
	root   *os.Root // the log folder; nil when there is none
	file   *os.File
	name   string
	size   int64
	max    int64
	keep   int // set-aside files kept; older ones are removed
	budget *budget
}

func newLogger(path string, max int64) *logger {
	l := &logger{out: os.Stdout, max: max, keep: 8, budget: newBudget(defaultRates())}
	if path == "" {
		return l
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		fmt.Fprintf(os.Stderr, "ipp-printer: log folder unavailable, stdout only: %v\n", err)
		return l
	}
	l.root, l.name = root, filepath.Base(path)
	l.open()
	return l
}

func (l *logger) open() {
	f, err := l.root.OpenFile(l.name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ipp-printer: log file unavailable, stdout only: %v\n", err)
		l.file = nil
		return
	}
	l.file, l.size = f, 0
	if st, err := f.Stat(); err == nil {
		l.size = st.Size()
	}
}

// rotate renames a full file aside with a timestamp and opens a new one (#120).
func (l *logger) rotate() {
	l.file.Close()
	stamp := l.name + "." + time.Now().UTC().Format("20060102-150405")
	target := stamp
	for n := 2; ; n++ {
		if _, err := l.root.Stat(target); err != nil {
			break
		}
		target = fmt.Sprintf("%s.%d", stamp, n)
	}
	l.root.Rename(l.name, target)
	l.prune()
	l.open()
}

// prune removes the oldest set-aside files, so that the folder stays bounded
// whatever arrives. The names sort by their timestamp.
func (l *logger) prune() {
	aside, err := fs.Glob(l.root.FS(), l.name+".*")
	if err != nil {
		return
	}
	sort.Slice(aside, func(i, j int) bool { return asideOrder(aside[i]) < asideOrder(aside[j]) })
	for _, name := range aside[:max(0, len(aside)-l.keep)] {
		l.root.Remove(name)
	}
}

// asideOrder pads the counter of names made within one second.
func asideOrder(name string) string {
	stem, counter := name, "1"
	if i := strings.LastIndexByte(name, '.'); i >= 0 && len(name)-i < 10 {
		stem, counter = name[:i], name[i+1:]
	}
	return stem + "." + strings.Repeat("0", max(0, 9-len(counter))) + counter
}

// flush writes the summaries of what was counted instead of written; final
// asks for all of it, as at a stop.
func (l *logger) flush(final bool) {
	for _, e := range l.budget.drain(final) {
		l.write(e)
	}
}

func (l *logger) emit(e event) {
	if e, ok := l.budget.admit(e); ok {
		l.write(e)
	}
}

// maxLine bounds one line, and with it what a second of events can write.
const maxLine = 16 << 10

// encode returns the event as one line of at most maxLine bytes, leaving out
// attributes from the end of the list where it has to.
func encode(e event) []byte {
	for {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false) // "<" stays one byte, not six
		enc.Encode(e)
		if b.Len() <= maxLine || len(e.Attributes) == 0 {
			return b.Bytes()
		}
		e.Attributes, e.Shortened = e.Attributes[:len(e.Attributes)*3/4], true
	}
}

// write puts one line into the log, and one more when the day's bytes are gone.
func (l *logger) write(e event) {
	if l.put(e) {
		l.put(event{Event: "flood", Reason: "daily log budget used up: until midnight UTC only first prints are written, summaries come hourly"})
	}
}

// put writes the line and says whether it was the one that used up the budget.
func (l *logger) put(e event) bool {
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	e.Sensor = "ipp-printer"
	// The persona of the host the PJL printer on port 9100 belongs to.
	e.Persona = "meridian-legacy"
	e.Site = "meridian-hamburg-dc1"
	e.Asset = "legacy-svc-02"
	e.Organization = "Meridian Retail Systems Ltd."
	e.Port = 631
	line := encode(e)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.out.Write(line)
	if l.file != nil && l.max > 0 && l.size >= l.max {
		l.rotate()
	}
	if l.file != nil {
		n, _ := l.file.Write(line)
		l.size += int64(n)
	}
	return l.budget.spend(len(line))
}
