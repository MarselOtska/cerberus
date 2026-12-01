package config

import (
	"net/url"
	"strconv"
	"strings"
)

// ValidBaseURL reports whether s is a reason.base_url the model key and the
// pack may be sent to: https to any host, or http only to a loopback literal
// (localhost, 127.0.0.1 or ::1) for a local server such as Ollama; a host,
// no user or password, no query, no fragment, at most MaxBaseURL bytes, a
// port in 1..65535 if any, a path that does not end in "//", and
// in the form url.Parse writes back, so no odd escape or case can make two
// readers see two hosts. pack.ValidBaseURL is the same rule, checked again
// where the Reason job reads the pack; a test keeps the two equal.
func ValidBaseURL(s string) bool {
	if s == "" || len(s) > MaxBaseURL {
		return false
	}

	u, err := url.Parse(s)
	if err != nil || u.String() != s || u.Opaque != "" || u.User != nil || u.Host == "" || u.Hostname() == "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" ||
		strings.HasSuffix(u.Path, "//") || !validPort(u.Port()) {
		return false
	}

	switch u.Scheme {
	case "https":
		return true
	case "http":
		return loopbackHost(u.Hostname())
	default:
		return false
	}
}

// IsLoopbackURL reports whether s is a valid base URL whose host is a
// loopback literal. Such a server is on this machine, so it may run without
// a key.
func IsLoopbackURL(s string) bool {
	if !ValidBaseURL(s) {
		return false
	}

	u, err := url.Parse(s)

	return err == nil && loopbackHost(u.Hostname())
}

// loopbackHost reports whether host is a loopback literal: the names, not any
// address that resolves to loopback, so no DNS answer decides.
func loopbackHost(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// validPort reports whether port, from url.URL.Port, is empty or a TCP port:
// url.Parse checks only that it is digits.
func validPort(port string) bool {
	if port == "" {
		return true
	}

	n, err := strconv.Atoi(port)

	return err == nil && n >= 1 && n <= 65535
}
