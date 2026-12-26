package main

// What the printer says about itself and what it does with each operation
// (RFC 8011). Nothing is printed, stored, fetched or forwarded: a job is a
// few numbers and names held in memory.
//
// The identity is the one the PJL service on port 9100 already gives
// (addons/dionaea/configs/printer.yaml): model, serial number and firmware
// must stay equal, and a test holds them to that file.

import (
	"crypto/rand"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	printerModel    = "Lexmark MS810dn"
	printerSerial   = "7018429"
	printerFirmware = "LW80.DN2.P024"
)

var documentFormats = []string{
	"application/octet-stream", "application/pdf", "application/postscript",
	"application/vnd.hp-PCL", "application/vnd.hp-PCLXL", "image/pwg-raster", "image/urf", "text/plain",
}

var supportedOperations = []int{0x0002, 0x0004, 0x0005, 0x0006, 0x0008, 0x0009, 0x000a, 0x000b}

// Job states (RFC 8011 section 5.3.7).
const (
	jobPending    = 3
	jobProcessing = 5
	jobCanceled   = 7
	jobAborted    = 8
	jobCompleted  = 9
)

const (
	maxJobs        = 500
	documentWait   = 60 * time.Second // multiple-operation-time-out
	printTime      = 6 * time.Second
	uriPath        = "/ipp/print"
	maxNameLength  = 255
	maxHostLength  = 80
	defaultJobHost = "localhost"
)

type job struct {
	id       int
	owner    string // source address; one visitor never sees another's jobs
	name     string
	user     string
	created  time.Time
	ready    time.Time // when the document was complete
	open     bool      // waiting for Send-Document
	canceled bool
	octets   int64
}

func (j *job) state(now time.Time) (int, string) {
	switch {
	case j.canceled:
		return jobCanceled, "job-canceled-by-user"
	case j.open && now.Sub(j.created) > documentWait:
		return jobAborted, "aborted-by-system"
	case j.open:
		return jobPending, "job-incoming"
	case now.Sub(j.ready) < j.duration():
		return jobProcessing, "job-printing"
	}
	return jobCompleted, "job-completed-successfully"
}

// duration is how long the job prints: a short job takes a moment, a large
// one noticeably longer.
func (j *job) duration() time.Duration {
	return printTime + min(time.Duration(j.octets>>17)*time.Second, 2*time.Minute)
}

type printer struct {
	mu      sync.Mutex
	jobs    []*job
	nextJob int
	// Job numbers up to reserved are written down, so that a restart goes on
	// counting instead of starting somewhere else.
	reserved int
	folder   *os.Root
	started  time.Time
	now      func() time.Time
	uuid     string // of this installation, never one from this repository
}

var uuidForm = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

const uuidFile = "printer-uuid"

// deviceUUID returns the printer-uuid kept in the folder, making one on the
// first start: a device keeps its UUID, and two installations never share one.
// root may be nil (no folder): the UUID then lasts until the next start.
func deviceUUID(root *os.Root) string {
	if root != nil {
		if b, err := root.ReadFile(uuidFile); err == nil && uuidForm.Match(b) {
			return string(b)
		}
	}
	b := make([]byte, 16)
	rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	id := fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
	if root != nil {
		if err := root.WriteFile(uuidFile, []byte(id), 0o640); err != nil {
			fmt.Fprintf(os.Stderr, "ipp-printer: a restart changes the printer's UUID: %v\n", err)
		}
	}
	return id
}

const (
	counterFile = "job-counter"
	reserveJobs = 20
)

// keepJobNumbers goes on where the counter written in the folder stands.
func (p *printer) keepJobNumbers(root *os.Root) {
	if root == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.folder = root
	if b, err := root.ReadFile(counterFile); err == nil {
		if n, err := strconv.Atoi(string(b)); err == nil && n > 0 && n < 1<<30 {
			p.nextJob = n
		}
	}
	p.reserve()
}

// reserve writes down a number above every job given out so far. p.mu is held.
func (p *printer) reserve() {
	if p.folder == nil || p.nextJob < p.reserved {
		return
	}
	p.reserved = p.nextJob + reserveJobs
	if err := p.folder.WriteFile(counterFile, []byte(strconv.Itoa(p.reserved)), 0o640); err != nil {
		fmt.Fprintf(os.Stderr, "ipp-printer: a restart changes the job numbers: %v\n", err)
	}
}

// newPrinter starts with an up-time and a job number of a device that has
// been in use for a while. seed only moves these two numbers.
func newPrinter(seed uint32) *printer {
	return &printer{
		started: time.Now().Add(-time.Duration(3600+seed%(9*86400)) * time.Second),
		nextJob: 100 + int(seed%900),
		now:     time.Now,
	}
}

type outcome struct {
	status uint16
	groups []group
	jobID  int
}

func operationAttributes(extra ...attribute) group {
	return group{tagOperation, append([]attribute{
		{name: "attributes-charset", values: texts(vCharset, "utf-8")},
		{name: "attributes-natural-language", values: texts(vLanguage, "en-us")},
	}, extra...)}
}

func result(status uint16, more ...group) outcome {
	return outcome{status: status, groups: append([]group{operationAttributes()}, more...)}
}

// uriHost is the host the client addressed us by, reduced to the characters a
// host name or address can have.
func uriHost(printerURI, hostHeader string) string {
	host := ""
	if u, err := url.Parse(printerURI); err == nil {
		host = u.Host
	}
	if host == "" {
		host = hostHeader
	}
	if i := strings.LastIndexByte(host, ':'); i > strings.LastIndexByte(host, ']') {
		host = host[:i]
	}
	ok := len(host) <= maxHostLength && strings.IndexFunc(host, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-:[]", r))
	}) < 0
	if host == "" || !ok {
		return defaultJobHost
	}
	return host
}

func clip(s string) string { return short(s, maxNameLength) }

// short cuts a text to at most n bytes without splitting a character.
func short(s string, n int) string {
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// handle answers one request. documentBytes counts the data after the
// attributes; the bytes themselves are gone by now.
func (p *printer) handle(m *message, source, hostHeader string, documentBytes int64) outcome {
	if m.major != 1 && m.major != 2 {
		return result(stVersionNotSupported)
	}
	ops := []attribute{}
	for _, a := range m.attrs {
		if a.group == tagOperation {
			ops = append(ops, a)
		}
	}
	if m.requestID == 0 || len(ops) < 2 || ops[0].name != "attributes-charset" || ops[1].name != "attributes-natural-language" {
		return result(stBadRequest)
	}
	if cs := strings.ToLower(ops[0].values[0].String()); cs != "utf-8" && cs != "us-ascii" {
		return result(0x040d) // client-error-charset-not-supported
	}
	supported := false
	for _, id := range supportedOperations {
		supported = supported || int(m.code) == id
	}
	if !supported {
		return result(stOperationNotSupport)
	}
	uri := m.first("printer-uri")
	if uri == "" && m.first("job-uri") == "" {
		return result(stBadRequest)
	}
	base := "ipp://" + uriHost(uri, hostHeader) + ":631"

	switch m.code {
	case 0x000b:
		return result(stOK, group{tagPrinter, filter(p.attributes(base, source), m.get(tagOperation, "requested-attributes"))})
	case 0x0002, 0x0004, 0x0005:
		if f := m.first("document-format"); f != "" && !known(f) {
			return result(stFormatNotSupported)
		}
		ignored := unsupportedJobAttributes(m)
		if len(ignored) > 0 && m.first("ipp-attribute-fidelity") == "true" {
			return result(stNotSupported, group{tagUnsupport, ignored})
		}
		var o outcome
		switch {
		case m.code == 0x0004:
			o = result(stOK)
		case m.code == 0x0002 && documentBytes == 0:
			return result(stBadRequest)
		default:
			j := p.addJob(source, clip(m.first("job-name")), clip(m.first("requesting-user-name")), m.code == 0x0005, documentBytes)
			o = p.jobResult(base, j)
		}
		if len(ignored) > 0 {
			// RFC 8011 section 4.1.7: ignored, and said so.
			o.status = stOKIgnored
			o.groups = append([]group{o.groups[0], {tagUnsupport, ignored}}, o.groups[1:]...)
		}
		return o
	}

	if m.code == 0x000a {
		return p.listJobs(m, base, source)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	j := p.find(m, source)
	if j == nil {
		return result(stNotFound)
	}
	state, _ := j.state(p.now())
	switch m.code {
	case 0x0006:
		last := m.get(tagOperation, "last-document")
		if last == nil {
			return result(stBadRequest)
		}
		if state != jobPending {
			return result(stNotPossible)
		}
		if f := m.first("document-format"); f != "" && !known(f) {
			return result(stFormatNotSupported)
		}
		j.octets += documentBytes
		if last.values[0].String() == "true" {
			j.open, j.ready = false, p.now()
		}
		return p.jobResultLocked(base, j)
	case 0x0008:
		if state == jobCompleted || state == jobCanceled || state == jobAborted {
			o := result(stNotPossible)
			o.jobID = j.id
			return o
		}
		j.canceled = true
		o := result(stOK)
		o.jobID = j.id
		return o
	}
	// Get-Job-Attributes
	o := result(stOK, group{tagJob, filter(p.jobAttributes(base, j), m.get(tagOperation, "requested-attributes"))})
	o.jobID = j.id
	return o
}

// jobTicket lists the job attributes this printer acts on.
var jobTicket = map[string]bool{
	"copies": true, "finishings": true, "media": true, "media-col": true, "orientation-requested": true,
	"print-quality": true, "printer-resolution": true, "sides": true,
}

func unsupportedJobAttributes(m *message) []attribute {
	out := []attribute{}
	for _, a := range m.attrs {
		if a.group == tagJob && !jobTicket[a.name] && len(out) < maxLoggedAttributes {
			out = append(out, attribute{name: a.name, values: []value{{vUnsupported, nil}}})
		}
	}
	return out
}

func known(format string) bool {
	for _, f := range documentFormats {
		if strings.EqualFold(f, format) {
			return true
		}
	}
	return false
}

func (p *printer) addJob(source, name, user string, open bool, octets int64) *job {
	p.mu.Lock()
	defer p.mu.Unlock()
	if name == "" {
		name = "Untitled"
	}
	if user == "" {
		user = "anonymous"
	}
	now := p.now()
	j := &job{id: p.nextJob, owner: source, name: name, user: user, created: now, ready: now, open: open, octets: octets}
	p.nextJob++
	p.reserve()
	if p.jobs = append(p.jobs, j); len(p.jobs) > maxJobs {
		p.jobs = append(p.jobs[:0], p.jobs[len(p.jobs)-maxJobs:]...)
	}
	return j
}

// find resolves job-id or job-uri among the source's own jobs. p.mu is held.
func (p *printer) find(m *message, source string) *job {
	id := 0
	if a := m.get(tagOperation, "job-id"); a != nil {
		id, _ = a.values[0].integer()
	} else if uri := m.first("job-uri"); uri != "" {
		id, _ = strconv.Atoi(uri[strings.LastIndexByte(uri, '/')+1:])
	}
	for _, j := range p.jobs {
		if j.id == id && j.owner == source {
			return j
		}
	}
	return nil
}

func (p *printer) jobResult(base string, j *job) outcome {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.jobResultLocked(base, j)
}

func (p *printer) jobResultLocked(base string, j *job) outcome {
	state, reason := j.state(p.now())
	o := result(stOK, group{tagJob, []attribute{
		{name: "job-id", values: ints(vInteger, j.id)},
		{name: "job-uri", values: texts(vURI, base+uriPath+"/"+strconv.Itoa(j.id))},
		{name: "job-state", values: ints(vEnum, state)},
		{name: "job-state-reasons", values: texts(vKeyword, reason)},
	}})
	o.jobID = j.id
	return o
}

func (p *printer) listJobs(m *message, base, source string) outcome {
	p.mu.Lock()
	defer p.mu.Unlock()
	completed := m.first("which-jobs") == "completed"
	limit := 100
	if a := m.get(tagOperation, "limit"); a != nil {
		if n, ok := a.values[0].integer(); ok && n > 0 && n < limit {
			limit = n
		}
	}
	user := ""
	if m.first("my-jobs") == "true" {
		if user = clip(m.first("requesting-user-name")); user == "" {
			user = "anonymous"
		}
	}
	requested := m.get(tagOperation, "requested-attributes")
	if requested == nil {
		requested = &attribute{values: texts(vKeyword, "job-id", "job-uri")}
	}
	o := result(stOK)
	for i := len(p.jobs) - 1; i >= 0 && len(o.groups) <= limit; i-- {
		j := p.jobs[i]
		state, _ := j.state(p.now())
		if j.owner != source || (state >= jobCanceled) != completed || user != "" && j.user != user {
			continue
		}
		o.groups = append(o.groups, group{tagJob, filter(p.jobAttributes(base, j), requested)})
	}
	return o
}

func (p *printer) seconds(t time.Time) int { return int(t.Sub(p.started).Seconds()) }

func (p *printer) jobAttributes(base string, j *job) []attribute {
	state, reason := j.state(p.now())
	started, done := value{vNoValue, nil}, value{vNoValue, nil}
	if state != jobPending && state != jobAborted {
		started = intValue(vInteger, p.seconds(j.ready))
	}
	if state >= jobCanceled {
		done = intValue(vInteger, p.seconds(j.ready.Add(j.duration())))
	}
	return []attribute{
		{name: "job-id", values: ints(vInteger, j.id)},
		{name: "job-uri", values: texts(vURI, base+uriPath+"/"+strconv.Itoa(j.id))},
		{name: "job-printer-uri", values: texts(vURI, base+uriPath)},
		{name: "job-name", values: texts(vName, j.name)},
		{name: "job-originating-user-name", values: texts(vName, j.user)},
		{name: "job-state", values: ints(vEnum, state)},
		{name: "job-state-reasons", values: texts(vKeyword, reason)},
		{name: "job-k-octets", values: ints(vInteger, int((j.octets+1023)/1024))},
		{name: "time-at-creation", values: ints(vInteger, p.seconds(j.created))},
		{name: "time-at-processing", values: []value{started}},
		{name: "time-at-completed", values: []value{done}},
		{name: "job-printer-up-time", values: ints(vInteger, p.seconds(p.now()))},
	}
}

// jobTemplate names the printer attributes of the "job-template" group.
var jobTemplate = map[string]bool{
	"copies-default": true, "copies-supported": true, "finishings-default": true, "finishings-supported": true,
	"media-col-default": true, "output-bin-default": true, "output-bin-supported": true, "media-default": true, "media-supported": true, "media-ready": true, "orientation-requested-default": true,
	"orientation-requested-supported": true, "print-quality-default": true, "print-quality-supported": true,
	"printer-resolution-default": true, "printer-resolution-supported": true, "sides-default": true, "sides-supported": true,
}

// a4Collection is media-col for the loaded paper: a collection is its begin
// tag, name and value pairs, and its end tag, all sent without a name
// (RFC 8010 section 3.1.6). Sizes are in hundredths of a millimetre.
func a4Collection() []value {
	member := func(name string) value { return value{vMemberName, []byte(name)} }
	begin, end := value{vBeginColl, nil}, value{vEndColl, nil}
	return []value{
		begin, member("media-size"),
		begin, member("x-dimension"), intValue(vInteger, 21000), member("y-dimension"), intValue(vInteger, 29700), end,
		member("media-type"), {vKeyword, []byte("stationery")},
		end,
	}
}

// filter applies requested-attributes (RFC 8011 section 4.2.5.1).
func filter(all []attribute, requested *attribute) []attribute {
	if requested == nil {
		return all
	}
	want := map[string]bool{}
	for _, v := range requested.values {
		want[v.String()] = true
	}
	out := []attribute{}
	for _, a := range all {
		template := jobTemplate[a.name]
		if want["all"] || want[a.name] || template && want["job-template"] ||
			!template && (want["printer-description"] || want["job-description"]) {
			out = append(out, a)
		}
	}
	return out
}

func (p *printer) attributes(base, source string) []attribute {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	queued := 0
	for _, j := range p.jobs {
		if s, _ := j.state(now); s < jobCanceled && j.owner == source {
			queued++
		}
	}
	state := 3 // idle
	if queued > 0 {
		state = 4 // processing
	}
	one := func(name string, tag byte, s ...string) attribute {
		return attribute{name: name, values: texts(tag, s...)}
	}
	num := func(name string, tag byte, n ...int) attribute { return attribute{name: name, values: ints(tag, n...)} }
	media := []string{"iso_a4_210x297mm", "iso_a5_148x210mm", "iso_c5_162x229mm", "na_letter_8.5x11in", "na_legal_8.5x14in", "na_number-10_4.125x9.5in"}
	return []attribute{
		one("printer-uri-supported", vURI, base+uriPath),
		one("uri-security-supported", vKeyword, "none"),
		one("uri-authentication-supported", vKeyword, "none"),
		one("printer-name", vName, printerModel),
		one("printer-location", vText, ""),
		one("printer-info", vText, printerModel),
		one("printer-more-info", vURI, "http://"+strings.TrimSuffix(strings.TrimPrefix(base, "ipp://"), ":631")+"/"),
		one("printer-make-and-model", vText, printerModel),
		one("printer-device-id", vText, "MFG:Lexmark;CMD:PCL,POSTSCRIPT,PDF;MDL:MS810dn;CLS:PRINTER;SN:"+printerSerial+";"),
		one("printer-uuid", vURI, p.uuid),
		one("printer-firmware-name", vName, "MS810dn"),
		one("printer-firmware-string-version", vText, printerFirmware),
		one("printer-firmware-version", vOctetString, printerFirmware),
		num("printer-state", vEnum, state),
		one("printer-state-reasons", vKeyword, "none"),
		one("ipp-versions-supported", vKeyword, "1.0", "1.1", "2.0"),
		num("operations-supported", vEnum, supportedOperations...),
		{name: "multiple-document-jobs-supported", values: []value{boolValue(false)}},
		num("multiple-operation-time-out", vInteger, int(documentWait.Seconds())),
		one("charset-configured", vCharset, "utf-8"),
		one("charset-supported", vCharset, "us-ascii", "utf-8"),
		one("natural-language-configured", vLanguage, "en-us"),
		one("generated-natural-language-supported", vLanguage, "en-us"),
		one("document-format-default", vMimeType, "application/octet-stream"),
		one("document-format-supported", vMimeType, documentFormats...),
		{name: "printer-is-accepting-jobs", values: []value{boolValue(true)}},
		num("queued-job-count", vInteger, queued),
		one("pdl-override-supported", vKeyword, "attempted"),
		num("printer-up-time", vInteger, p.seconds(now)),
		{name: "printer-current-time", values: []value{dateTimeValue(now)}},
		one("compression-supported", vKeyword, "none"),
		{name: "color-supported", values: []value{boolValue(false)}},
		num("pages-per-minute", vInteger, 55),
		{name: "copies-default", values: ints(vInteger, 1)},
		{name: "copies-supported", values: []value{rangeValue(1, 999)}},
		num("finishings-default", vEnum, 3),
		num("finishings-supported", vEnum, 3),
		one("media-default", vKeyword, "iso_a4_210x297mm"),
		one("media-supported", vKeyword, media...),
		one("media-ready", vKeyword, "iso_a4_210x297mm"),
		{name: "media-col-default", values: a4Collection()},
		num("orientation-requested-default", vEnum, 3),
		num("orientation-requested-supported", vEnum, 3, 4, 5, 6),
		num("print-quality-default", vEnum, 4),
		num("print-quality-supported", vEnum, 3, 4, 5),
		{name: "printer-resolution-default", values: []value{dpiValue(600)}},
		{name: "printer-resolution-supported", values: []value{dpiValue(300), dpiValue(600), dpiValue(1200)}},
		one("output-bin-default", vKeyword, "face-down"),
		one("output-bin-supported", vKeyword, "face-down"),
		one("sides-default", vKeyword, "two-sided-long-edge"),
		one("sides-supported", vKeyword, "one-sided", "two-sided-long-edge", "two-sided-short-edge"),
		one("marker-names", vName, "Black Cartridge"),
		one("marker-types", vKeyword, "toner-cartridge"),
		one("marker-colors", vName, "#000000"),
		num("marker-levels", vInteger, 43),
		num("marker-low-levels", vInteger, 10),
		num("marker-high-levels", vInteger, 100),
	}
}
