package main

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// What stands before the user part: scheme://, or what is left of it when it is
// mistyped. An address inside a path is part of what was asked for.
var scheme = regexp.MustCompile(`(?i)^(?:[a-z][a-z0-9+.-]*://|(?:rtsps?|rtspu|https?):/|//|[^/:?#]+:[^/?#]*@)`)

// Ports that follow the name of a camera, not of a user.
var ports = []string{"80", "443", "554", "8000", "8080", "8554", "8899"}

// What is surely a host behind an @: a name with a dot or a port. Then the
// number before it was the beginning of a password, not a port.
var hostHere = regexp.MustCompile(`^(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|[A-Za-z0-9-]+:[0-9]{1,5}|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?(?:[/?#]|$)`)

// authority gives where the user part and the host of an address lie: up to
// the first / ? or #. A password typed with one of these is still found, by
// what stands before it, which is no host with a port.
func authority(target string) (start, at int, found bool) {
	start = len(scheme.FindString(target))
	if start == 0 {
		return 0, 0, false
	}
	if target[start-1] == '@' { // user:password@host without a scheme
		start = 0
	}
	rest := target[start:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at = strings.LastIndexByte(rest[:end], '@'); at >= 0 {
		return start, start + at, true
	}
	if host, port, ok := strings.Cut(rest[:end], ":"); ok && rest[0] != '[' {
		_, err := strconv.ParseUint(port, 10, 16)
		at = strings.LastIndexByte(rest, '@')
		if port != "" && err == nil && (strings.Contains(host, ".") ||
			slices.Contains(ports, port) && !hostHere.MatchString(rest[at+1:])) {
			return 0, 0, false
		}
		return start, start + at, at >= 0
	}
	return 0, 0, false
}

// Cameras of many makers take a sign-in in the path or the query:
// /live?user=a&password=b, /user=a_password=b_channel=1, ?auth=<base64 of a:b>.
const (
	name = iota + 1
	secret
	both
	beside // a secret only beside a name: p= and key= are often something else
)

var (
	keys = map[string]int{
		"user": name, "username": name, "usr": name, "usrname": name, "login": name, "loginuse": name, "loginuser": name, "account": name,
		"password": secret, "passwd": secret, "passw": secret, "pass": secret, "pwd": secret, "pw": secret, "psw": secret, "pswd": secret,
		"userpassword": secret, "userpwd": secret, "loginpas": secret, "loginpass": secret, "secret": secret, "passphrase": secret, "token": secret,
		"p": beside, "key": beside,
		"auth": both, "authorization": both, "basic": both,
	}
	keyHere = regexp.MustCompile(`^[A-Za-z0-9%\[\]]{1,60}?(?:=|%3[Dd])`)
	sign    = regexp.MustCompile(`(?:=|%3[Dd])$`)
	named   = regexp.MustCompile(`(?i)[/?&;#_](?:u|usr|user|username|login|account)(?:=|%3d)`)
	// Where a value ends. In a query a password may hold / ? _ and #.
	pathEnd = regexp.MustCompile(`[&;?/#]|_[A-Za-z]+=`)
	nameEnd = regexp.MustCompile(`[&;/#]|_[A-Za-z]+=`)
	// A ; only when another key follows it.
	secretEnd = regexp.MustCompile(`&|;[A-Za-z0-9%\[\]]{1,60}=|(?i:/trackID=[0-9]+/?$)`) // the track is added to the address by the player
)

// word is the name of a key: password, password[] and user[password] are one.
func word(key string) string {
	key = strings.ToLower(unescape(key))
	if i := strings.LastIndexByte(key, '['); i >= 0 {
		if inner := strings.TrimSuffix(key[i+1:], "]"); inner != "" {
			return inner
		}
		return key[:i]
	}
	return key
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// pair reads the base64 of user:password.
func pair(value string) (user, password string, ok bool) {
	value = strings.TrimRight(strings.TrimPrefix(unescape(value), "Basic "), "=")
	for _, encoding := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := encoding.DecodeString(value); err == nil && utf8.Valid(b) {
			if user, password, ok = strings.Cut(string(b), ":"); ok {
				return user, password, true
			}
		}
	}
	return "", "", false
}

// take removes the values of the keys above and returns the first of each kind
// that is not empty.
func take(target string) (rest, user, password string) {
	var b strings.Builder
	query, hasName := false, named.MatchString(target)
	for i := 0; i < len(target); {
		key := ""
		if i == 0 || strings.IndexByte("/?&;#_", target[i-1]) >= 0 {
			key = keyHere.FindString(target[i:])
		}
		kind := 0
		if key != "" {
			kind = keys[word(sign.ReplaceAllString(key, ""))]
		}
		if kind == beside {
			if kind = 0; hasName {
				kind = secret
			}
		}
		if kind == 0 {
			query = query || target[i] == '?'
			b.WriteByte(target[i])
			i++
			continue
		}
		b.WriteString(key)
		i += len(key)
		until := pathEnd
		if query {
			if until = secretEnd; kind == name {
				until = nameEnd
			}
		}
		end := len(target)
		if n := until.FindStringIndex(target[i:]); n != nil {
			end = i + n[0]
		}
		value := target[i:end]
		var u, p string
		switch kind {
		case name:
			u = unescape(value)
		case secret:
			p = unescape(value)
		case both:
			var ok bool
			if u, p, ok = pair(value); !ok {
				b.WriteString(value) // says nothing about a sign-in
			}
		}
		if user == "" {
			user = u
		}
		if password == "" {
			password = p
		}
		i = end
	}
	return b.String(), user, password
}

// signIn takes what an address holds to sign in with out of it. The rest is
// what the log shows as the path.
func signIn(target string) (rest, user, password string) {
	rest = target
	if start, at, ok := authority(target); ok {
		user, password, _ = strings.Cut(target[start:at], ":")
		user, password = unescape(user), unescape(password)
		rest = target[:start] + target[at+1:]
	}
	rest, u, p := take(rest)
	if user == "" && password == "" {
		user, password = u, p
	}
	return rest, user, password
}

// inText is an address with a sign-in inside another text.
var inText = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://)([^/\s:@]*):([^/\s@]*)@`)

// headerText is the text of a header without the sign-in of an address in it.
func headerText(e *event, text string) string {
	if m := inText.FindStringSubmatch(text); m != nil && e.Username == "" && e.Password == "" {
		e.Username, e.Password, e.AuthScheme = clean(unescape(m[2])), clean(unescape(m[3])), "url"
	}
	return clean(inText.ReplaceAllString(text, "$1"))
}

// address notes the path of a request and the sign-in it holds. What the client
// sent in a header made for it comes first.
func address(e *event, target string) string {
	rest, user, password := signIn(target)
	e.Path = clean(rest)
	if e.Username == "" && e.Password == "" && user+password != "" {
		e.Username, e.Password = clean(user), clean(password)
		if e.AuthScheme == "" {
			e.AuthScheme = "url"
		}
	}
	return rest
}
