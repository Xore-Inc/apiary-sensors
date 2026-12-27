//go:build lab

// The lab mode (APIARY#4470): the sensor serves a fixture, a folder of static
// pages accepted beforehand (tools/http_fixture.py), and keeps two small tables:
// made-up sessions, and which buttons each source address has pressed. A page that
// depends on a button is one of the accepted files; nothing a visitor sends is
// ever served. Classifying and logging a request stay the sensor's own.
// Nothing here talks to a model or anything else.
//
// Built only with `go build -tags lab`, so that no running decoy holds it.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	labMaxSessions = 1000
	labSessionLife = 30 * time.Minute
	labMaxBytes    = 256 << 10
	labMaxFlags    = 6
	labMaxChanged  = 1000
	labChangeLife  = 24 * time.Hour
)

type labRoute struct {
	Path  string   `json:"path"`
	Page  string   `json:"page"`
	Auth  bool     `json:"auth"`
	Flags []string `json:"flags"`
}

// labAction is a button: pressing it sets Flag for the visitor's address.
type labAction struct {
	Path string `json:"path"`
	Flag string `json:"flag"`
	To   string `json:"to"`
}

type labChange struct {
	flags map[string]bool
	seen  time.Time
}

// variant names the file for a page once the changes in done were made, as
// tools/http_fixture.py names it.
func variant(page string, flags []string, done map[string]bool) string {
	name := strings.TrimSuffix(page, ".html")
	for _, f := range flags {
		if done[f] {
			name += "_" + f
		}
	}
	return name + ".html"
}

type labFixture struct {
	Scenario struct {
		Cookie   string `json:"cookie"`
		Accounts []struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"accounts"`
		SignIn struct {
			Path          string `json:"path"`
			UsernameField string `json:"username_field"`
			PasswordField string `json:"password_field"`
			Success       string `json:"success"`
			FailurePage   string `json:"failure_page"`
		} `json:"sign_in"`
		SignOut struct {
			Path string `json:"path"`
			To   string `json:"to"`
		} `json:"sign_out"`
	}
	NotFound string
	Routes   map[string]labRoute
	Actions  map[string]labAction
	Pages    map[string][]byte
	Digest   string
}

type labSession struct {
	signedIn bool
	seen     time.Time
}

type labState struct {
	lab *labServer
}

type labFields struct {
	Fixture    string `json:"fixture,omitempty"`
	LabSession string `json:"lab_session,omitempty"`
}

type labServer struct {
	fixture  *labFixture
	now      func() time.Time
	mu       sync.Mutex
	sessions map[string]*labSession
	changes  map[string]*labChange
}

// loadFixture reads the folder once and refuses it unless it is the accepted
// version: want is the digest recorded for it.
func loadFixture(dir, want string) (*labFixture, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	names := []string{"routes.json", "scenario.json"}
	pages, err := fs.Glob(root.FS(), "pages/*.html")
	if err != nil {
		return nil, err
	}
	names = append(names, pages...)
	sort.Strings(names)
	f := &labFixture{Routes: map[string]labRoute{}, Actions: map[string]labAction{}, Pages: map[string][]byte{}}
	total, size := sha256.New(), 0
	files := map[string][]byte{}
	for _, name := range names {
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a file", name)
		}
		if size += int(info.Size()); size > labMaxBytes {
			return nil, errors.New("fixture too large")
		}
		data, err := root.ReadFile(name)
		if err != nil {
			return nil, err
		}
		files[name] = data
		fmt.Fprintf(total, "%s\x00%d\x00", name, len(data))
		total.Write(data)
	}
	f.Digest = hex.EncodeToString(total.Sum(nil))
	if f.Digest != want {
		return nil, fmt.Errorf("fixture is %s, not the accepted %s", f.Digest, want)
	}
	var routes struct {
		Routes   []labRoute  `json:"routes"`
		Actions  []labAction `json:"actions"`
		NotFound string      `json:"not_found"`
	}
	if err := json.Unmarshal(files["routes.json"], &routes); err != nil {
		return nil, fmt.Errorf("routes.json: %w", err)
	}
	if err := json.Unmarshal(files["scenario.json"], &f.Scenario); err != nil {
		return nil, fmt.Errorf("scenario.json: %w", err)
	}
	need := []string{routes.NotFound, f.Scenario.SignIn.FailurePage}
	for _, r := range routes.Routes {
		if len(r.Flags) > labMaxFlags {
			return nil, fmt.Errorf("route %q depends on too much", r.Path)
		}
		f.Routes[r.Path] = r
		for set := range 1 << len(r.Flags) {
			done := map[string]bool{}
			for i, flag := range r.Flags {
				done[flag] = set&(1<<i) != 0
			}
			need = append(need, variant(r.Page, r.Flags, done))
		}
	}
	for _, a := range routes.Actions {
		f.Actions[a.Path] = a
	}
	for _, page := range need {
		data, ok := files[page]
		if !ok {
			return nil, fmt.Errorf("page %q is missing", page)
		}
		f.Pages[page] = data
	}
	f.NotFound = routes.NotFound
	if f.Scenario.Cookie == "" || f.Scenario.SignIn.Path == "" {
		return nil, errors.New("scenario.json is incomplete")
	}
	return f, nil
}

func newLabServer(f *labFixture) *labServer {
	return &labServer{fixture: f, now: time.Now, sessions: map[string]*labSession{}, changes: map[string]*labChange{}}
}

// changed returns what the buttons pressed from this address have set. A real
// application keeps a change after sign-out; keeping it per address does that
// without one visitor seeing another's. With make, the entry is created; the
// table is bounded and the longest unseen entry gives way.
func (l *labServer) changed(address string, create bool) map[string]bool {
	now := l.now()
	if c := l.changes[address]; c != nil && now.Sub(c.seen) < labChangeLife {
		c.seen = now
		return c.flags
	}
	if !create {
		return nil
	}
	if len(l.changes) >= labMaxChanged {
		oldest, when := "", now.Add(time.Second)
		for id, c := range l.changes {
			if c.seen.Before(when) {
				oldest, when = id, c.seen
			}
		}
		delete(l.changes, oldest)
	}
	l.changes[address] = &labChange{flags: map[string]bool{}, seen: now}
	return l.changes[address].flags
}

// labInit loads LAB_FIXTURE_DIR; without it the sensor behaves as usual, and
// with a folder that is not the accepted one it does not start.
func (s *server) labInit() {
	dir := os.Getenv("LAB_FIXTURE_DIR")
	if dir == "" {
		return
	}
	f, err := loadFixture(dir, os.Getenv("LAB_FIXTURE_SHA256"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "lab fixture: %v\n", err)
		os.Exit(1)
	}
	s.lab = newLabServer(f)
}

// session returns the visitor's entry, making one for a visitor who brings no
// known cookie. The table is bounded: the longest unseen entry gives way.
func (l *labServer) session(w http.ResponseWriter, r *http.Request) (string, *labSession) {
	now := l.now()
	if c, err := r.Cookie(l.fixture.Scenario.Cookie); err == nil {
		if s := l.sessions[c.Value]; s != nil && now.Sub(s.seen) < labSessionLife {
			s.seen = now
			return c.Value, s
		}
	}
	if len(l.sessions) >= labMaxSessions {
		oldest, when := "", now.Add(time.Second)
		for id, s := range l.sessions {
			if s.seen.Before(when) {
				oldest, when = id, s.seen
			}
		}
		delete(l.sessions, oldest)
	}
	b := make([]byte, 16)
	rand.Read(b)
	id := hex.EncodeToString(b)
	l.sessions[id] = &labSession{seen: now}
	http.SetCookie(w, &http.Cookie{Name: l.fixture.Scenario.Cookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return id, l.sessions[id]
}

func (l *labServer) signIn(body []byte) bool {
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return false
	}
	user, password := form.Get(l.fixture.Scenario.SignIn.UsernameField), form.Get(l.fixture.Scenario.SignIn.PasswordField)
	ok := 0
	for _, a := range l.fixture.Scenario.Accounts {
		ok |= subtle.ConstantTimeCompare([]byte(a.Username), []byte(user)) & subtle.ConstantTimeCompare([]byte(a.Password), []byte(password))
	}
	return ok == 1
}

func (s *server) labServe(w http.ResponseWriter, r *http.Request, e *event, body []byte) bool {
	if s.lab == nil {
		return false
	}
	s.lab.serve(w, r, e, body, s.serverHdr)
	return true
}

func (l *labServer) serve(w http.ResponseWriter, r *http.Request, e *event, body []byte, serverHeader string) {
	f := l.fixture
	l.mu.Lock()
	defer l.mu.Unlock()
	w.Header().Set("Server", serverHeader)
	w.Header().Set("Cache-Control", "no-store")
	id, session := l.session(w, r)
	sum := sha256.Sum256([]byte(id))
	e.Fixture, e.LabSession = f.Digest[:12], hex.EncodeToString(sum[:6])

	page := func(status int, name string) {
		e.Status = status
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// The same framing for every page, however long.
		w.Header().Set("Content-Length", strconv.Itoa(len(f.Pages[name])))
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			w.Write(f.Pages[name])
		}
	}
	redirect := func(to string) {
		e.Status = http.StatusSeeOther
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusSeeOther)
	}
	path := r.URL.Path
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case path == f.Scenario.SignOut.Path:
		session.signedIn = false
		redirect(f.Scenario.SignOut.To)
	case path == f.Scenario.SignIn.Path && r.Method == http.MethodPost:
		e.AuthOutcome = string(authSimulated)
		if session.signedIn = l.signIn(body); session.signedIn {
			redirect(f.Scenario.SignIn.Success)
		} else {
			page(http.StatusOK, f.Scenario.SignIn.FailurePage)
		}
	case f.Actions[path].Path != "" && r.Method == http.MethodPost:
		if !session.signedIn {
			redirect(f.Scenario.SignIn.Path)
			return
		}
		action := f.Actions[path]
		l.changed(e.SrcIP, true)[action.Flag] = true
		redirect(action.To)
	default:
		route, ok := f.Routes[strings.TrimSuffix(path, "/")]
		if path == "/" {
			route, ok = f.Routes["/"]
		}
		switch {
		case !ok || !read:
			page(http.StatusNotFound, f.NotFound)
		case route.Auth && !session.signedIn:
			redirect(f.Scenario.SignIn.Path)
		default:
			page(http.StatusOK, variant(route.Page, route.Flags, l.changed(e.SrcIP, false)))
		}
	}
}
