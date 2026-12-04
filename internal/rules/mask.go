package rules

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

// maskFindings hides the secrets in the evidence of every finding of fs, so
// a rule that returns its findings through it cannot quote a secret on any
// path. known are literal secrets the rule read from the file, hidden
// wherever they appear. Each distinct evidence line is masked once, however
// many findings cite it.
func maskFindings(fs []review.Finding, known map[string]bool) []review.Finding {
	masked := map[string]string{}

	for i := range fs {
		lines := strings.Split(fs[i].Evidence.Raw(), "\n")

		for j, line := range lines {
			m, ok := masked[line]
			if !ok {
				m = maskLine(line, known)
				masked[line] = m
			}

			lines[j] = m
		}

		fs[i].Evidence = review.NewUntrusted(strings.Join(lines, "\n"))
	}

	return fs
}

// maxLineSecrets bounds the distinct secrets hidden in one line. Past it
// the whole line is one placeholder: failing closed shows nothing.
const maxLineSecrets = 64

// maskLine hides every secret in line. The line is read as a list of JSON
// strings, decoded, and as a list of words with \/ read as /, both as
// written and with JSONC comments blanked, so a quote in a comment cannot
// shift which text is a string. A string or word written with an escape is
// hidden whole when its decoded form holds a secret, since no part of the
// text as written may match it; one with no escape has only its secrets
// hidden. Reading the units is linear in the line, and at most
// maxLineSecrets distinct secrets are then searched for in it, so the cost
// is linear in the line.
func maskLine(line string, known map[string]bool) string {
	hide, ok := lineSecrets(line, known, maxLineSecrets)
	if !ok {
		return review.Redacted
	}

	return review.NewUntrusted(line).Mask(hide).Raw()
}

// lineSecrets are the distinct texts to hide in line, read as maskLine
// describes; false when there are more than limit of them (no limit when
// limit is negative).
func lineSecrets(line string, known map[string]bool, limit int) ([]review.Untrusted, bool) {
	seen := map[string]bool{}

	var hide []review.Untrusted

	add := func(hs []review.Untrusted) bool {
		for _, h := range hs {
			if seen[h.Raw()] {
				continue
			}

			if len(hide) == limit {
				return false
			}

			seen[h.Raw()] = true
			hide = append(hide, h)
		}

		return true
	}

	for _, text := range []string{line, string(stripJSONC([]byte(line)))} {
		strs := jsonUnits(text)
		if !add(unitSecrets(strs, known)) || !add(unitSecrets(wordUnits(text), known)) || !add(escapedWords(strs, known)) ||
			!add(ruleSecrets(text, known)) {
			return nil, false
		}
	}

	return hide, true
}

// escapedWords are the JSON strings written with an escape whose decoded
// text, read as words or as tool rules, holds a secret: a shell command in a
// JSON string (mysql -p\"pw\", "Bash(mysql -p\"pw\")"), whose quotes the
// line as written escapes. Each is hidden whole, since no part of the text
// as written may match the decoded secret. Each string is decoded and split
// once, so the cost stays linear.
func escapedWords(strs []unit, known map[string]bool) []review.Untrusted {
	var hide []review.Untrusted

	for _, u := range strs {
		if u.raw != u.val && (len(unitSecrets(wordUnits(u.val), known)) > 0 || len(ruleSecrets(u.val, known)) > 0) {
			hide = append(hide, review.NewUntrusted(u.raw))
		}
	}

	return hide
}

// toolRule is a tool permission rule, a name and the text inside its
// parentheses, up to the closing one or the end: Bash(mysql -ppw:*) in
// Claude Code settings or allowed-tools, run_shell_command(git push) in
// Gemini CLI's. RE2, so a scan is linear and its matches do not overlap.
var toolRule = regexp.MustCompile(`[A-Za-z][\w-]*\(([^()]*)`)

// ruleSecrets are the secrets of the commands inside the tool rules of s,
// each read as a shell command of its own, without the :* that ends a
// prefix rule: as one word, Bash(mysql is no tool that takes -p.
func ruleSecrets(s string, known map[string]bool) []review.Untrusted {
	var hide []review.Untrusted

	for _, m := range toolRule.FindAllStringSubmatchIndex(s, -1) {
		cmd := strings.TrimSuffix(s[m[2]:m[3]], ":*")
		hide = append(hide, unitSecrets(wordUnits(cmd), known)...)
	}

	return hide
}

// unit is a JSON string or a word as written on a line and as decoded. For
// a word, gap is the text between it and the word before it.
type unit struct {
	raw, val, gap string
}

// gluedByQuote reports whether u is written right after the unit before it
// with only an opening quote between them (-p'pw', -p"pw").
func (u unit) gluedByQuote() bool {
	return u.gap == `"` || u.gap == "'"
}

// jsonUnits are the double-quoted strings of a line, each decoded as JSON;
// one that does not decode is read with \/ as /.
func jsonUnits(line string) []unit {
	var out []unit

	for _, raw := range jsonStrings(line) {
		var v string
		if json.Unmarshal([]byte(`"`+raw+`"`), &v) != nil {
			v = strings.ReplaceAll(raw, `\/`, "/")
		}

		out = append(out, unit{raw: raw, val: v})
	}

	return out
}

// wordUnits are the words of a line split at spaces and quotes, each read
// with \/ as /.
func wordUnits(line string) []unit {
	var out []unit

	end := 0

	for _, sp := range fieldSpans(line, urlSep) {
		w := line[sp[0]:sp[1]]
		out = append(out, unit{raw: w, val: strings.ReplaceAll(w, `\/`, "/"), gap: line[end:sp[0]]})
		end = sp[1]
	}

	return out
}

// unitSecrets are the texts to hide in units: for each unit whose value
// holds a secret, the whole unit when it was written with an escape, else
// each secret. A unit may be a secret by the units before it
// (contextSecrets).
func unitSecrets(units []unit, known map[string]bool) []review.Untrusted {
	var (
		hide  []review.Untrusted
		tools credTools
	)

	for i, u := range units {
		found := append(valueSecrets(u.val, known), contextSecrets(units, i, &tools)...)

		switch {
		case len(found) == 0:
		case u.raw != u.val:
			hide = append(hide, review.NewUntrusted(u.raw))
		default:
			hide = append(hide, partSecrets(u.raw, found)...)
		}

		if endsCommand(u.val) {
			tools = credTools{}
		}
	}

	return hide
}

// minSecretLen is the shortest secret hidden on its own. A secret is
// hidden wherever its text appears on the line, so a short one would hide
// every copy of its letters; it is hidden with the unit that holds it
// instead.
const minSecretLen = 4

// partSecrets are the texts to hide for the secrets found in a unit written
// with no escape: each secret, or the whole unit when a secret is shorter
// than minSecretLen (https://u:pw1@host, admin:pw1). A unit that short is
// left as it is: hiding it would hide every copy of its letters.
func partSecrets(raw string, found []string) []review.Untrusted {
	var hide []review.Untrusted

	for _, s := range found {
		switch {
		case len(s) >= minSecretLen:
			hide = append(hide, review.NewUntrusted(s))
		case len(raw) >= minSecretLen:
			return []review.Untrusted{review.NewUntrusted(raw)}
		}
	}

	return hide
}

// credTools records which tools that take a password after -p (sshpass,
// mysql, docker or podman login, helm registry login) the current command
// has named.
type credTools struct {
	sshpass, mysql, login bool
}

// note records the tool unit i names.
func (t *credTools) note(units []unit, i int) {
	switch path.Base(units[i].val) {
	case "sshpass":
		t.sshpass = true
	case "mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump":
		t.mysql = true
	case "login":
		switch {
		case i > 0 && (path.Base(units[i-1].val) == "docker" || path.Base(units[i-1].val) == "podman"):
			t.login = true
		case i > 1 && units[i-1].val == "registry" && path.Base(units[i-2].val) == "helm":
			t.login = true
		}
	}
}

// any reports whether the command has named a tool that takes -p.
func (t *credTools) any() bool {
	return t.sshpass || t.mysql || t.login
}

// endsCommand reports whether w ends a shell command, after which the
// tools before it no longer read the words.
func endsCommand(w string) bool {
	switch w {
	case ";", "&&", "||", "|", "&":
		return true
	}

	return strings.HasSuffix(w, ";")
}

// contextSecrets are the secrets unit i holds because of the units before
// it: the value after a credential-named flag or key (--password v,
// API_KEY=v, X-Api-Key: v) that looks like a secret for that name, the
// password of -u or --user user:password, an Authorization header's
// credential, and -p's value after a tool that takes a password there
// (sshpass -p pw, docker login -p pw, mysql -ppw or -p'pw'). A $ reference
// is not a secret, and neither is the unit after one. A YAML anchor, alias
// or tag may stand between a key and its value (password: &a !!str pw), so
// the context of a unit is the unit before any of them. Such a word is still
// read as a value too: a password may start with !, & or *.
func contextSecrets(units []unit, i int, tools *credTools) []string {
	tools.note(units, i)

	j := i - 1
	for j > 0 && yamlProperty(units, j) {
		j--
	}

	if j < 0 {
		return nil
	}

	v, prev := units[i].val, quotedKey(units, j)

	// A $ user may come with a literal password ("$USER:pw"); flagPassword
	// refuses only a $ password. --user="admin:pw" splits at the quote into
	// --user= and the quoted value.
	if userFlag(prev) || userFlag(strings.TrimSuffix(prev, "=")) && units[i].gluedByQuote() {
		return flagPassword(v)
	}

	if reference(v) {
		return nil
	}

	out := gluedSecrets(v, tools)

	if prev == "-p" && (tools.sshpass || tools.login || tools.mysql && units[i].gluedByQuote()) {
		out = append(out, v)
	}

	if reference(prev) {
		return out
	}

	if name := strings.TrimRight(strings.TrimLeft(prev, "-"), ":="); credentialKey(name) && literalSecret(name, v) {
		out = append(out, v)
	}

	return append(out, authSecrets(units, i)...)
}

// quotedKey is unit j, or the key and unit j when unit j is the : or =
// right after a quoted key ("password": or 'password'=), which the quote
// splits from its name.
func quotedKey(units []unit, j int) string {
	if v := units[j].val; (v == ":" || v == "=") && j > 0 && units[j].gluedByQuote() {
		return units[j-1].val + v
	}

	return units[j].val
}

// yamlNode is a YAML anchor (&name), alias (*name) or tag (!, !name,
// !!name, !prefix!name) as one word. An anchor's name is any run of
// non-space characters, Unicode and brackets included, as lenient parsers
// read it.
var yamlNode = regexp.MustCompile(`^(?:[&*]\S+|!(?:[\w.-]*!)?[\w.:/%-]*)$`)

// yamlProperty reports whether unit j is a YAML anchor, alias or tag; a
// verbatim tag (!<tag:yaml.org,2002:str>) splits at its angle brackets into
// ! and the unit after it.
func yamlProperty(units []unit, j int) bool {
	return yamlNode.MatchString(units[j].val) || units[j].gap == "<" && j > 0 && units[j-1].val == "!"
}

// gluedSecrets are the values glued to a short flag: the password of
// -uuser:password, and -p's password after a tool that takes one there.
func gluedSecrets(v string, tools *credTools) []string {
	if len(v) < 3 || v[0] != '-' || reference(v[2:]) {
		return nil
	}

	switch {
	case v[1] == 'u' || v[1] == 'U':
		return flagPassword(v[2:])
	case v[1] == 'p' && tools.any():
		return []string{v[2:]}
	}

	return nil
}

// authSecrets are the credential unit i holds as an Authorization header's
// value, of any scheme: the unit after the header name, the part after a
// header name glued to it (Authorization:v), or the unit after the scheme
// word when the scheme is a unit of its own (Authorization: Basic b64) and
// the value is on the same header, with no quote between them.
func authSecrets(units []unit, i int) []string {
	v, prev := units[i].val, units[i-1].val

	if rest, ok := gluedHeader(v); ok {
		if scheme(rest) {
			return nil
		}

		return credential(rest)
	}

	switch {
	case authName(prev) && scheme(v) && i+1 < len(units) && !quoteBetween(units[i+1]):
		return nil
	case authName(prev):
		if s, rest, ok := strings.Cut(v, " "); ok && scheme(s) {
			v = strings.TrimSpace(rest)
		}

		return credential(v)
	case schemeWord(units, i-1) && !quoteBetween(units[i]):
		return credential(v)
	}

	return nil
}

// schemeWord reports whether unit j is an Authorization header's scheme
// word: one after the header name on the same header, or glued to it
// (Authorization:Bearer).
func schemeWord(units []unit, j int) bool {
	if rest, ok := gluedHeader(units[j].val); ok {
		return scheme(rest)
	}

	return j > 0 && authName(units[j-1].val) && scheme(units[j].val) && !quoteBetween(units[j])
}

// gluedHeader is the text after an Authorization header name that w starts
// with, glued to it (Authorization:Bearer, Authorization:v).
func gluedHeader(w string) (string, bool) {
	for _, n := range []string{"authorization:", "proxy-authorization:"} {
		if len(w) > len(n) && strings.EqualFold(w[:len(n)], n) {
			return w[len(n):], true
		}
	}

	return "", false
}

// quoteBetween reports whether a quote stands between u and the unit
// before it, so they are not in one header.
func quoteBetween(u unit) bool {
	return strings.ContainsAny(u.gap, `"'`)
}

// credential is v as a secret, unless it is empty or a $ reference.
func credential(v string) []string {
	if v == "" || reference(v) {
		return nil
	}

	return []string{v}
}

// authName reports whether w names an Authorization header.
func authName(w string) bool {
	n := strings.TrimSuffix(w, ":")

	return strings.EqualFold(n, "authorization") || strings.EqualFold(n, "proxy-authorization")
}

// scheme reports whether w may be an authentication scheme: a word of
// letters only.
func scheme(w string) bool {
	if w == "" || len(w) > 20 {
		return false
	}

	for _, r := range w {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}

	return true
}

// userFlag reports whether w is a flag whose value is user:password (curl
// -u, --user, -U, --proxy-user).
func userFlag(w string) bool {
	switch w {
	case "-u", "--user", "-U", "--proxy-user":
		return true
	}

	return false
}

// flagPassword is the password of a user:password value, unless it is
// empty or a $ reference.
func flagPassword(v string) []string {
	if _, pw, ok := strings.Cut(v, ":"); ok && pw != "" && !reference(pw) {
		return []string{pw}
	}

	return nil
}

// reference reports whether w is a shell variable reference ($X, ${X}),
// which names a secret without holding it.
func reference(w string) bool {
	return strings.HasPrefix(w, "$")
}

// valueSecrets are the secrets in a decoded value: the value itself or a
// part between separators that is a known secret or has a token's shape, a
// URL's password and query secrets, whole, and the value of a name=value
// pair whose name names a credential.
func valueSecrets(v string, known map[string]bool) []string {
	var out []string

	if known[v] || literalSecret("", v) {
		out = append(out, v)
	}

	for _, part := range strings.FieldsFunc(v, valueSep) {
		if known[part] || literalSecret("", part) {
			out = append(out, part)
		}
	}

	for _, word := range strings.FieldsFunc(v, urlSep) {
		out = append(out, querySecrets(word)...)
	}

	return append(out, pairSecrets(v)...)
}

// pairSecrets are the values of name=value pairs in s (a URL query, a
// --flag=value, an env assignment) that are literal secrets for their name.
// A value in quotes right after the = (API_KEY="v", --password='v') is the
// piece the quote opens. It is linear in s.
func pairSecrets(s string) []string {
	var out []string

	pieces := fieldSpans(s, pairSep)

	for i, p := range pieces {
		k, v, ok := strings.Cut(s[p[0]:p[1]], "=")
		if !ok {
			k, v, ok = strings.Cut(s[p[0]:p[1]], ":")
		}
		if ok && v == "" && i+1 < len(pieces) && pieces[i+1][0] == p[1]+1 && strings.ContainsRune(`"'`, rune(s[p[1]])) {
			v = s[pieces[i+1][0]:pieces[i+1][1]]
		}

		if ok && literalSecret(unescape(strings.TrimLeft(k, "-")), v) {
			out = append(out, v)
		}

		if ok && userFlag(k) {
			out = append(out, flagPassword(v)...)
		}
	}

	return out
}

// fieldSpans are the start and end of each run of s between separators, as
// strings.FieldsFunc splits it.
func fieldSpans(s string, sep func(rune) bool) [][2]int {
	var out [][2]int

	start := -1

	for i, r := range s {
		switch {
		case sep(r) && start >= 0:
			out = append(out, [2]int{start, i})
			start = -1
		case !sep(r) && start < 0:
			start = i
		}
	}

	if start >= 0 {
		out = append(out, [2]int{start, len(s)})
	}

	return out
}

// urlSep splits a line into the words a URL may be: a URL holds no space or
// quote.
func urlSep(r rune) bool {
	return strings.ContainsRune(" \t\"'`<>", r)
}

// pairSep splits a line into name=value pairs.
func pairSep(r rune) bool {
	return strings.ContainsRune(",;&?# \t\"'", r)
}

// valueSep splits a string into the values it may carry: flag=value,
// key:value, a query, a URL's user:password@, a list or words; a quote ends
// a value on a raw line.
func valueSep(r rune) bool {
	return strings.ContainsRune("=:@,;&? \t\"", r)
}

// jsonStrings are the contents, as written, of the double-quoted strings in
// a line, comments included; an unterminated string runs to the end of the
// line and ends the scan.
func jsonStrings(line string) []string {
	var out []string

	for i := 0; i < len(line); i++ {
		if line[i] != '"' {
			continue
		}

		j := stringEnd(line, i+1)
		if j >= len(line) {
			// A string the line does not close runs to its end: a JSON
			// string cannot span lines.
			if len(line) > i+1 {
				out = append(out, line[i+1:])
			}

			break
		}

		if j > i+1 {
			out = append(out, line[i+1:j])
		}

		i = j
	}

	return out
}

// stringEnd is the index of the quote that closes a JSON string whose text
// starts at i, past its escapes; len(line) or more when the line does not
// close it.
func stringEnd(line string, i int) int {
	for i < len(line) && line[i] != '"' {
		if line[i] == '\\' {
			i++
		}

		i++
	}

	return i
}
