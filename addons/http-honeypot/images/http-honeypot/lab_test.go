//go:build lab

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The same number tools/tests/test_http_fixture.py computes for the folder.
const labDigest = "6b6474682f9ba60375a62f4af90694aa9b6d449d8055d5e2f07409dc7bb0a74e"

const labDir = "testdata/lab-fixture"

type labVisitor struct {
	address string // empty: the usual one
	t       *testing.T
	s       *server
	cookie  *http.Cookie
}

func labSensor(t *testing.T) (*server, string) {
	t.Helper()
	f, err := loadFixture(labDir, labDigest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "http.json")
	s := &server{log: newLogger(path), sensor: "http-honeypot", serverHdr: "nginx", tarpitEnabled: true}
	s.lab = newLabServer(f)
	return s, path
}

func (v *labVisitor) do(method, path, body string) (int, string, http.Header) {
	v.t.Helper()
	r := httptest.NewRequest(method, "http://app.example"+path, strings.NewReader(body))
	r.RemoteAddr = "203.0.113.5:40000"
	if v.address != "" {
		r.RemoteAddr = v.address
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if v.cookie != nil {
		r.AddCookie(v.cookie)
	}
	w := httptest.NewRecorder()
	v.s.ServeHTTP(w, r)
	res := w.Result()
	if c := res.Cookies(); len(c) > 0 {
		v.cookie = c[0]
	}
	data, _ := io.ReadAll(res.Body)
	headers := res.Header.Clone()
	headers.Del("Set-Cookie")
	return res.StatusCode, string(data), headers
}

// walk is the reviewers' task: in, look around, refresh, out, and try again.
func (v *labVisitor) walk() []string {
	v.t.Helper()
	var seen []string
	for _, step := range []struct{ method, path, body string }{
		{"GET", "/", ""},
		{"GET", "/login", ""},
		{"POST", "/login", "username=reader&password=wrong"},
		{"POST", "/login", "username=reader&password=open-the-door"},
		{"GET", "/", ""},
		{"GET", "/notes/1", ""},
		{"GET", "/notes/1", ""},
		{"GET", "/notes/2", ""},
		{"GET", "/wp-login.php", ""},
		{"POST", "/logout", ""},
		{"GET", "/notes/1", ""},
	} {
		status, body, headers := v.do(step.method, step.path, step.body)
		h, _ := json.Marshal(headers)
		seen = append(seen, step.method+" "+step.path+" "+http.StatusText(status)+" "+string(h)+" "+body)
	}
	return seen
}

func TestLabAnswersTheSameAcrossRunsAndRestarts(t *testing.T) {
	first, _ := labSensor(t)
	one := (&labVisitor{t: t, s: first}).walk()
	two := (&labVisitor{t: t, s: first}).walk()
	restarted, _ := labSensor(t)
	three := (&labVisitor{t: t, s: restarted}).walk()
	for i := range one {
		if one[i] != two[i] || one[i] != three[i] {
			t.Fatalf("step %d differs:\n%s\n%s\n%s", i, one[i], two[i], three[i])
		}
	}
	for i, want := range []string{
		"GET / See Other", "GET /login OK", "POST /login OK", "POST /login See Other", "GET / OK",
		"GET /notes/1 OK", "GET /notes/1 OK", "GET /notes/2 Not Found", "GET /wp-login.php Not Found",
		"POST /logout See Other", "GET /notes/1 See Other",
	} {
		if !strings.HasPrefix(one[i], want) {
			t.Errorf("step %d: %.80s, want %s", i, one[i], want)
		}
	}
}

func TestLabSessionsAreApartAndBounded(t *testing.T) {
	s, _ := labSensor(t)
	in, out := &labVisitor{t: t, s: s}, &labVisitor{t: t, s: s}
	in.do("POST", "/login", "username=reader&password=open-the-door")
	if status, _, _ := out.do("GET", "/notes/1", ""); status != http.StatusSeeOther {
		t.Fatalf("the other visitor got %d", status)
	}
	if status, _, _ := in.do("GET", "/notes/1", ""); status != http.StatusOK {
		t.Fatalf("the signed-in visitor got %d", status)
	}
	// A session ends with a restart and with time.
	restarted, _ := labSensor(t)
	in.s = restarted
	if status, _, _ := in.do("GET", "/notes/1", ""); status != http.StatusSeeOther {
		t.Fatalf("after a restart: %d", status)
	}
	in.do("POST", "/login", "username=reader&password=open-the-door")
	restarted.lab.now = func() time.Time { return time.Now().Add(labSessionLife + time.Minute) }
	if status, _, _ := in.do("GET", "/notes/1", ""); status != http.StatusSeeOther {
		t.Fatalf("after its time: %d", status)
	}
	for range labMaxSessions + 50 {
		(&labVisitor{t: t, s: s}).do("GET", "/login", "")
	}
	if n := len(s.lab.sessions); n > labMaxSessions {
		t.Fatalf("%d sessions", n)
	}
}

func TestLabButtonChangesOnlyThatVisitorsPages(t *testing.T) {
	s, _ := labSensor(t)
	signIn := "username=reader&password=open-the-door"
	v := &labVisitor{t: t, s: s}
	if status, _, h := v.do("POST", "/notes/1/done", ""); status != http.StatusSeeOther || h.Get("Location") != "/login" {
		t.Fatalf("a button without signing in: %d %q", status, h.Get("Location"))
	}
	v.do("POST", "/login", signIn)
	_, before, h := v.do("GET", "/notes/1", "")
	if !strings.Contains(before, "/notes/1/done") || h.Get("Content-Length") != strconv.Itoa(len(before)) {
		t.Fatalf("before: %s %q", before, h.Get("Content-Length"))
	}
	if status, _, _ := v.do("GET", "/notes/1/done", ""); status != http.StatusNotFound {
		t.Fatalf("reading the button's address: %d", status)
	}
	if status, _, h := v.do("POST", "/notes/1/done", ""); status != http.StatusSeeOther || h.Get("Location") != "/notes/1" {
		t.Fatalf("the button: %d %q", status, h.Get("Location"))
	}
	_, after, _ := v.do("GET", "/notes/1", "")
	_, home, _ := v.do("GET", "/", "")
	if !strings.Contains(after, "Done.") || !strings.Contains(home, "Nothing is open.") {
		t.Fatalf("after: %s %s", after, home)
	}
	// Kept beyond the session, for this address only.
	again := &labVisitor{t: t, s: s}
	again.do("POST", "/login", signIn)
	if _, body, _ := again.do("GET", "/notes/1", ""); body != after {
		t.Fatal("the change was lost with the session")
	}
	other := &labVisitor{t: t, s: s, address: "198.51.100.9:40000"}
	other.do("POST", "/login", signIn)
	if _, body, _ := other.do("GET", "/notes/1", ""); body != before {
		t.Fatal("another address sees the change")
	}
	s.lab.now = func() time.Time { return time.Now().Add(labChangeLife + time.Minute) }
	late := &labVisitor{t: t, s: s}
	late.do("POST", "/login", signIn)
	if _, body, _ := late.do("GET", "/notes/1", ""); body != before {
		t.Fatal("a change outlived its time")
	}
	for i := range labMaxChanged + 50 {
		s.lab.changed(strconv.Itoa(i), true)
	}
	if n := len(s.lab.changes); n > labMaxChanged {
		t.Fatalf("%d changes", n)
	}
}

func TestLabEventsAreComplete(t *testing.T) {
	s, path := labSensor(t)
	steps := (&labVisitor{t: t, s: s}).walk()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != len(steps) {
		t.Fatalf("%d events for %d requests", len(lines), len(steps))
	}
	session := ""
	for i, line := range lines {
		var e event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Fixture != labDigest[:12] || e.LabSession == "" || e.Status == 0 || e.Category == "" {
			t.Fatalf("event %d: %s", i, line)
		}
		if i > 0 && e.LabSession != session {
			t.Fatalf("event %d changes session", i)
		}
		session = e.LabSession
	}
	// The sensor's own redaction stays in charge of what is written.
	if strings.Contains(string(data), "open-the-door") || strings.Contains(string(data), "wrong") {
		t.Fatal("a password reached the log")
	}
}

func TestLabTakesOnlyTheAcceptedVersion(t *testing.T) {
	copyOf := func(change func(dir string)) string {
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(labDir)); err != nil {
			t.Fatal(err)
		}
		change(dir)
		return dir
	}
	changed := copyOf(func(dir string) {
		os.WriteFile(filepath.Join(dir, "pages/note-1.html"), []byte("<p>other</p>"), 0o600)
	})
	if _, err := loadFixture(changed, labDigest); err == nil {
		t.Fatal("a changed page was taken")
	}
	linked := copyOf(func(dir string) {
		os.Remove(filepath.Join(dir, "pages/note-1.html"))
		os.Symlink("/etc/hostname", filepath.Join(dir, "pages/note-1.html"))
	})
	if _, err := loadFixture(linked, labDigest); err == nil {
		t.Fatal("a link out of the folder was taken")
	}
	// Going back is naming the earlier folder and its number again.
	if _, err := loadFixture(copyOf(func(string) {}), labDigest); err != nil {
		t.Fatal(err)
	}
}
