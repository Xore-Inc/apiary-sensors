package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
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
	SrcIP        string   `json:"src_ip"`
	SrcPort      int      `json:"src_port"`
	Port         int      `json:"port"`
	Session      string   `json:"session"`
	Event        string   `json:"event"`
	Method       string   `json:"method,omitempty"`
	Path         string   `json:"path,omitempty"`
	Host         string   `json:"host_header,omitempty"`
	UserAgent    string   `json:"user_agent,omitempty"`
	HTTPStatus   int      `json:"http_status,omitempty"`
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
	Reason       string   `json:"reason,omitempty"`
}

type logger struct {
	mu   sync.Mutex
	out  io.Writer
	file *os.File
	path string
	size int64
	max  int64
}

func newLogger(path string, max int64) *logger {
	l := &logger{out: os.Stdout, path: path, max: max}
	l.open()
	return l
}

func (l *logger) open() {
	if l.path == "" {
		return
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ipp-printer: log file %q unavailable, stdout only: %v\n", l.path, err)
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
	target := l.path + "." + time.Now().UTC().Format("20060102-150405")
	for n := 2; ; n++ {
		if _, err := os.Stat(target); err != nil {
			break
		}
		target = fmt.Sprintf("%s.%s.%d", l.path, time.Now().UTC().Format("20060102-150405"), n)
	}
	os.Rename(l.path, target)
	l.open()
}

func (l *logger) emit(e event) {
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	e.Sensor = "ipp-printer"
	// The persona of the host the PJL printer on port 9100 belongs to.
	e.Persona = "meridian-legacy"
	e.Site = "meridian-hamburg-dc1"
	e.Asset = "legacy-svc-02"
	e.Organization = "Meridian Retail Systems Ltd."
	e.Port = 631
	b, _ := json.Marshal(e)
	line := append(b, '\n')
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
}
