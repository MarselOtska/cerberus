package github

import "strings"

// nextLink returns the target of the rel="next" entry of a Link header, or ""
// when there is none. A header that does not parse is an error rather than
// "no next page": stopping early would plan comments against a partial list
// and post a second summary.
//
// It is a hand parser of RFC 8288 link-values, kept small enough to fuzz: a
// list of <target> followed by ;-separated parameters, where a quoted value
// may hold commas and semicolons.
func nextLink(header string) (string, error) {
	rest := header

	for {
		rest = strings.TrimLeft(rest, " \t,")
		if rest == "" {
			return "", nil
		}

		if rest[0] != '<' {
			return "", ErrResponse
		}

		end := strings.IndexByte(rest, '>')
		if end < 0 {
			return "", ErrResponse
		}

		target := rest[1:end]

		params, tail, err := linkParams(rest[end+1:])
		if err != nil {
			return "", err
		}

		rest = tail

		if relNext(params) {
			if target == "" {
				return "", ErrResponse
			}

			return target, nil
		}
	}
}

// linkParams splits the parameters of one link-value from the rest of the
// header: everything up to the first comma outside a quoted string.
func linkParams(s string) (params []string, rest string, err error) {
	var (
		cur     strings.Builder
		quoted  bool
		escaped bool
	)

	for i := range len(s) {
		c := s[i]

		switch {
		case escaped:
			escaped = false
		case quoted && c == '\\':
			escaped = true

			continue
		case c == '"':
			quoted = !quoted

			continue
		case !quoted && c == ';':
			params = append(params, cur.String())
			cur.Reset()

			continue
		case !quoted && c == ',':
			return append(params, cur.String()), s[i+1:], nil
		}

		cur.WriteByte(c)
	}

	if quoted {
		return nil, "", ErrResponse
	}

	return append(params, cur.String()), "", nil
}

// relNext reports whether one of params is rel with "next" among its
// space-separated relation types.
func relNext(params []string) bool {
	for _, p := range params {
		key, value, ok := strings.Cut(p, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "rel") {
			continue
		}

		for _, rel := range strings.Fields(value) {
			if strings.EqualFold(rel, "next") {
				return true
			}
		}
	}

	return false
}
