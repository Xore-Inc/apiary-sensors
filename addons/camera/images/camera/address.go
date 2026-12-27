package main

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var scheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// authority gives where the user part and the host of an address lie: up to
// the first / ? or #. A password typed with one of these is still found, by a
// port that is no number.
func authority(target string) (start, at int, found bool) {
	start = len(scheme.FindString(target))
	if start == 0 { // only a path; an address inside it is part of what was asked for
		return 0, 0, false
	}
	rest := target[start:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	if at = strings.LastIndexByte(rest[:end], '@'); at >= 0 {
		return start, start + at, true
	}
	if _, port, ok := strings.Cut(rest[:end], ":"); ok && rest[0] != '[' {
		if _, err := strconv.Atoi(port); err != nil {
			at = strings.LastIndexByte(rest, '@')
			return start, start + at, at >= 0
		}
	}
	return 0, 0, false
}

// Cameras of many makers take a sign-in in the path or the query:
// /live?user=a&password=b, /user=a_password=b_channel=1.
var (
	nameKey   = regexp.MustCompile(`(?i)(?:^|[/?&;_])(?:user|username|usr|login)=`)
	secretKey = regexp.MustCompile(`(?i)(?:^|[/?&;_])(?:password|passwd|pass|pwd)=`)
	nextKey   = regexp.MustCompile(`[&;?/]|_[A-Za-z]+=`)
)

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// take removes the values of a key and returns the first that is not empty.
func take(target string, key *regexp.Regexp) (rest, value string) {
	var b strings.Builder
	for {
		m := key.FindStringIndex(target)
		if m == nil {
			b.WriteString(target)
			return b.String(), value
		}
		b.WriteString(target[:m[1]])
		target = target[m[1]:]
		end := len(target)
		if n := nextKey.FindStringIndex(target); n != nil {
			end = n[0]
		}
		if value == "" {
			value = unescape(target[:end])
		}
		target = target[end:]
	}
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
	rest, name := take(rest, nameKey)
	rest, secret := take(rest, secretKey)
	if user == "" && password == "" {
		user, password = name, secret
	}
	return rest, user, password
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
