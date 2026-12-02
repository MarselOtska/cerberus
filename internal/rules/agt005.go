package rules

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// AGT005ID is the rule ID of AGT-005, MCP server configuration.
const AGT005ID = "AGT-005"

// The messages of AGT-005. They name the server through the evidence, which
// starts on the server's name: the message is Cerberus's own text.
const (
	mcpNew       = "MCP configuration: new MCP server"
	mcpChanged   = "MCP configuration: changed MCP server"
	mcpRemote    = "MCP configuration: remote MCP server on a host not in rules.AGT-005.allow_remote_mcp"
	mcpUnpinned  = "MCP configuration: package launched without an exact version"
	mcpLiteral   = "MCP configuration: literal secret-looking value in env, headers, a URL query or a URL password instead of a ${VAR} reference"
	mcpAuto      = "MCP configuration: tools approved without a prompt"
	mcpEnableAll = "MCP configuration: enableAllProjectMcpServers approves every project MCP server"
	mcpEnabled   = "MCP configuration: enabledMcpjsonServers approves a project MCP server without a prompt"
	mcpTooMany   = "MCP configuration: file lists more servers than this rule reads, so its servers could not be checked"
	mcpParse     = "MCP configuration: file could not be parsed"
	mcpLink      = "MCP configuration: file is a symbolic link, so its servers could not be checked"
)

// maxJSONBytes caps the JSON configuration AGT-005 and AGT-006 decode. A
// settings file is a few kilobytes; a larger one is reported as unparsed
// rather than decoded.
const maxJSONBytes = 1 << 20

// maxServers caps the servers read from one file; past it the file is one
// finding instead of a scan.
const maxServers = 256

// mcpFile is a file that configures MCP servers: the key that holds them, and
// whether it is a Claude settings file, where enableAllProjectMcpServers
// lives.
type mcpFile struct {
	suffix string
	key    string
	claude bool
}

func mcpFiles() []mcpFile {
	return []mcpFile{
		{".mcp.json", "mcpServers", false},
		{".vscode/mcp.json", "servers", false},
		{".cursor/mcp.json", "mcpServers", false},
		{".claude/settings.json", "mcpServers", true},
		{".claude/settings.local.json", "mcpServers", true},
		{".gemini/settings.json", "mcpServers", false},
	}
}

// mcpFileOf matches p, at the root or in a subdirectory, by name without
// case: on macOS and Windows the clients open it whatever its case.
func mcpFileOf(p string) (mcpFile, bool) {
	p = strings.ToLower(p)

	for _, m := range mcpFiles() {
		if p == m.suffix || strings.HasSuffix(p, "/"+m.suffix) {
			return m, true
		}
	}

	return mcpFile{suffix: "", key: "", claude: false}, false
}

// agt005 compares an MCP configuration file's servers on base and head and
// reports, per new or changed server: that it is new or changed, a remote URL
// whose host allow does not hold, a package launched without an exact
// version, a literal secret in env, headers or a URL query, and tools approved without a
// prompt. In Claude settings, turning on enableAllProjectMcpServers and each
// name enabledMcpjsonServers adds are reported too. A head that does not parse is one finding. A removed server
// or file is not reported: it can no longer run.
func agt005(f changeset.File, base, head Tree, allow []string) []review.Finding {
	m, ok := mcpFileOf(f.NewPath.Raw())
	if !ok || f.Status == changeset.StatusDeleted {
		return nil
	}

	if f.NewMode == modeSymlink {
		return []review.Finding{unparsed(AGT005ID, mcpLink, f)}
	}

	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	doc, ok := decodeJSONC(content)
	servers, isObject := objectAt(doc, m.key)

	if !ok || !isObject {
		return []review.Finding{unparsed(AGT005ID, mcpParse, f)}
	}

	baseDoc := baseJSON(f, base)
	baseServers, _ := objectAt(baseDoc, m.key)
	lines := splitLines(content)

	var out []review.Finding
	if m.claude {
		out = claudeFindings(f.Path(), doc, baseDoc, lines)
	}

	if len(servers) > maxServers {
		return append(out, unparsed(AGT005ID, mcpTooMany, f))
	}

	pos := memberPositions(content, m.key)
	strs := stringLines(lines)
	secrets := fileSecrets(servers)

	for _, name := range slices.Sorted(maps.Keys(servers)) {
		was, had := baseServers[name]
		if had && sameJSON(was, servers[name]) {
			continue
		}

		s := server{
			name: name, value: servers[name], lines: lines, strs: strs,
			at: -1, col: 0, end: -1, secrets: secrets,
		}
		if p, ok := pos[name]; ok {
			s.at, s.col, s.end = p.at, p.col, p.end
		}

		out = append(out, s.findings(f.Path(), had, allow)...)
	}

	return out
}

// claudeFindings are the Claude Code settings that start project servers
// without a prompt: enableAllProjectMcpServers and enabledMcpjsonServers.
func claudeFindings(p review.Untrusted, doc, baseDoc map[string]any, lines []textLine) []review.Finding {
	var out []review.Finding

	if doc["enableAllProjectMcpServers"] == true && baseDoc["enableAllProjectMcpServers"] != true {
		at, _ := findText(lines, 0, 0, `"enableAllProjectMcpServers"`)
		out = append(out, citeFinding(AGT005ID, mcpEnableAll, p, lines, at, at))
	}

	return append(out, enabledFindings(p, doc, baseDoc, lines)...)
}

// enabledFindings reports each name enabledMcpjsonServers adds: Claude Code
// starts that project server without asking. It cites the line of the name,
// looked up in list order from the key on through the string index, so the
// work is linear in the file. More than maxServers names is one finding.
func enabledFindings(p review.Untrusted, doc, baseDoc map[string]any, lines []textLine) []review.Finding {
	before := map[string]bool{}
	for _, name := range stringList(baseDoc["enabledMcpjsonServers"]) {
		before[name] = true
	}

	at, _ := findText(lines, 0, 0, `"enabledMcpjsonServers"`)

	names := stringList(doc["enabledMcpjsonServers"])
	if len(names) > maxServers {
		return []review.Finding{citeFinding(AGT005ID, mcpTooMany, p, lines, at, at)}
	}

	idx := stringLines(lines)

	var out []review.Finding

	for _, name := range names {
		line := at
		if at >= 0 {
			if i := firstFrom(idx[quoted(name)], at); i >= 0 {
				line, at = i, i
			}
		}

		if !before[name] {
			before[name] = true
			out = append(out, citeFinding(AGT005ID, mcpEnabled, p, lines, line, line))
		}
	}

	return out
}

// server is one MCP server entry and where its name sits in the head file.
type server struct {
	name  string
	value any
	lines []textLine
	// strs indexes the lines of each JSON string as written, quotes included.
	strs map[string][]int
	at   int // index of the line holding the name, or -1
	col  int // byte offset just past the name on that line
	end  int // index of the line the server's value ends on, or -1
	// secrets are the literal secrets of every server in the file, so a line
	// that holds two servers is masked for both.
	secrets map[string]bool
}

// fileSecrets are the literal secrets in every server's env, headers and URL
// query. The work is linear in the servers' values.
func fileSecrets(servers map[string]any) map[string]bool {
	out := map[string]bool{}

	for _, v := range servers {
		cfg, _ := v.(map[string]any)

		for _, field := range []string{"env", "headers"} {
			values, _ := cfg[field].(map[string]any)
			addSecrets(out, values)
		}

		u, _ := remoteURL(cfg)
		for _, v := range querySecrets(u) {
			out[v] = true
		}
	}

	return out
}

// addSecrets adds the string values of values that are literal secrets.
func addSecrets(out map[string]bool, values map[string]any) {
	for k, x := range values {
		if v, ok := x.(string); ok && literalSecret(k, v) {
			out[v] = true
		}
	}
}

// querySecrets are the literal secrets a URL holds: a password in its
// userinfo (https://user:pw@host) that is not a $ reference, and the values
// of its query parameters that are literal secrets for their name, the
// name read percent-decoded (api%5Fkey is api_key). Each is returned as
// written, so it can be masked on the line.
func querySecrets(u string) []string {
	var out []string

	if pw := userPassword(u); pw != "" && !strings.HasPrefix(pw, "$") && !strings.Contains(pw, "${") {
		out = append(out, pw)
	}

	_, query, ok := strings.Cut(u, "?")
	if !ok {
		return out
	}

	query, _, _ = strings.Cut(query, "#")

	for _, pair := range strings.Split(query, "&") {
		if k, v, ok := strings.Cut(pair, "="); ok && literalSecret(unescape(k), v) {
			out = append(out, v)
		}
	}

	return out
}

// userPassword is the password in a URL's userinfo as written, "" when it
// has none.
func userPassword(u string) string {
	_, rest, ok := strings.Cut(u, "://")
	if !ok {
		return ""
	}

	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}

	i := strings.LastIndex(rest, "@")
	if i < 0 {
		return ""
	}

	_, pw, _ := strings.Cut(rest[:i], ":")

	return pw
}

// unescape is s percent-decoded as in a URL query, s itself when it does
// not decode.
func unescape(s string) string {
	if d, err := url.QueryUnescape(s); err == nil {
		return d
	}

	return s
}

func (s server) findings(p review.Untrusted, changed bool, allow []string) []review.Finding {
	msg := mcpNew
	if changed {
		msg = mcpChanged
	}

	out := []review.Finding{s.cite(p, msg, "")}

	cfg, ok := s.value.(map[string]any)
	if !ok {
		return out
	}

	u, remote := remoteURL(cfg)
	if remote && !allowedHost(u, allow) {
		out = append(out, s.cite(p, mcpRemote, bare(u)))
	}

	if len(querySecrets(u)) > 0 {
		out = append(out, s.cite(p, mcpLiteral, bare(u)))
	}

	command, _ := cfg["command"].(string)
	if spec, unpinned := unpinnedLaunch(command, stringList(cfg["args"])); unpinned {
		out = append(out, s.cite(p, mcpUnpinned, bare(spec)))
	}

	out = append(out, s.secretFindings(p, cfg)...)

	for _, key := range []string{"autoApprove", "alwaysAllow", "trust"} {
		if approves(cfg[key]) {
			out = append(out, s.cite(p, mcpAuto, quoted(key)))

			break
		}
	}

	return out
}

// cite builds a finding quoting one line of the server: the first line from
// its name to the end of its value that holds needle, or the name's line when
// needle is empty or not found. A quoted needle is looked up in the string
// index, so citing every key of a large env block stays linear. Every
// secret-looking string on that line is masked.
func (s server) cite(p review.Untrusted, msg, needle string) review.Finding {
	line := s.at
	if s.at >= 0 && needle != "" {
		if i := s.find(needle); i >= 0 {
			line = i
		}
	}

	f := citeFinding(AGT005ID, msg, p, s.lines, line, line)
	f.Evidence = s.mask(f.Evidence)

	return f
}

// find is the index of the first line of the server holding needle, past the
// name on the name's line; -1 when none does.
func (s server) find(needle string) int {
	at, ok := s.strs[needle]
	if !ok || !strings.HasPrefix(needle, `"`) {
		i, _ := findTextTo(s.lines, s.at, s.col, s.end, needle)

		return i
	}

	i := firstFrom(at, s.at)
	if i == s.at {
		if j, _ := findTextTo(s.lines, s.at, s.col, s.at, needle); j < 0 {
			i = firstFrom(at, s.at+1)
		}
	}

	if i < 0 || (s.end >= 0 && i > s.end) {
		return -1
	}

	return i
}

// mask hides every JSON string on a cited line whose decoded value is a
// literal secret of the server or has a token's shape, and every such secret
// inside a longer string (--token=...) or bare in a comment. It reads the text as written, so a
// secret written with escapes (\u0067hp_...) is hidden too. The line is read
// as written and with comments blanked, so a quote in a comment cannot shift
// which text is a string. The work is linear in the line, not in the secrets.
func (s server) mask(ev review.Untrusted) review.Untrusted {
	text := ev.Raw()
	hide := s.lineSecrets(text)
	hide = append(hide, s.lineSecrets(string(stripJSONC([]byte(text))))...)

	for _, part := range strings.FieldsFunc(text, valueSep) {
		if s.secret(part) {
			hide = append(hide, review.NewUntrusted(part))
		}
	}

	// A URL's secrets are hidden whole, as querySecrets reads them, so a
	// password holding a separator (u:p@ss@host) is not split apart.
	for _, part := range strings.FieldsFunc(text, urlSep) {
		for _, v := range querySecrets(part) {
			hide = append(hide, review.NewUntrusted(v))
		}
	}

	return ev.Mask(append(hide, pairSecrets(text)...))
}

// pairSecrets are the values of name=value pairs on a line (a URL query, a
// --flag=value) that are literal secrets for their name, whichever server or
// field they belong to.
func pairSecrets(line string) []review.Untrusted {
	var hide []review.Untrusted

	for _, piece := range strings.FieldsFunc(line, pairSep) {
		k, v, ok := strings.Cut(piece, "=")
		if ok && literalSecret(unescape(strings.TrimLeft(k, "-")), v) {
			hide = append(hide, review.NewUntrusted(v))
		}
	}

	return hide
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

// lineSecrets are the texts to hide in the strings of one line: a whole
// string, as written, whose value is a secret, or a secret inside a string's
// value.
func (s server) lineSecrets(line string) []review.Untrusted {
	var hide []review.Untrusted

	for _, raw := range jsonStrings(line) {
		var v string
		if json.Unmarshal([]byte(`"`+raw+`"`), &v) != nil {
			continue
		}

		inner := s.valueSecrets(v)

		switch {
		case s.secret(v):
			hide = append(hide, review.NewUntrusted(raw))
		case len(inner) > 0 && strings.ContainsRune(raw, '\\'):
			// Escapes (\/, \u0040) may write a secret in a form no part of
			// the raw text matches, so the whole string is hidden.
			hide = append(hide, review.NewUntrusted(raw))
		default:
			for _, part := range inner {
				hide = append(hide, review.NewUntrusted(part), review.NewUntrusted(bare(part)))
			}
		}
	}

	return hide
}

// valueSecrets are the secrets inside a decoded string value: each part
// between separators that is a secret, and each URL password or query
// secret, whole.
func (s server) valueSecrets(v string) []string {
	var out []string

	for _, part := range strings.FieldsFunc(v, valueSep) {
		if s.secret(part) {
			out = append(out, part)
		}
	}

	for _, word := range strings.FieldsFunc(v, urlSep) {
		out = append(out, querySecrets(word)...)
	}

	return out
}

func (s server) secret(v string) bool { return s.secrets[v] || literalSecret("", v) }

// valueSep splits a string into the values it may carry: flag=value,
// key:value, a query, a URL's user:password@, a list or words; a quote ends
// a value on a raw line.
func valueSep(r rune) bool {
	return strings.ContainsRune("=:@,;&? \t\"", r)
}

// jsonStrings are the contents, as written, of the double-quoted strings in
// a line, comments included; an unterminated string ends the scan.
func jsonStrings(line string) []string {
	var out []string

	for i := 0; i < len(line); i++ {
		if line[i] != '"' {
			continue
		}

		j := i + 1
		for j < len(line) && line[j] != '"' {
			if line[j] == '\\' {
				j++
			}

			j++
		}

		if j >= len(line) {
			break
		}

		if j > i+1 {
			out = append(out, line[i+1:j])
		}

		i = j
	}

	return out
}

// secretFindings reports each env or headers value that is a literal secret,
// citing its key's line with the value masked.
func (s server) secretFindings(p review.Untrusted, cfg map[string]any) []review.Finding {
	var out []review.Finding

	for _, field := range []string{"env", "headers"} {
		values, _ := cfg[field].(map[string]any)
		for _, k := range slices.Sorted(maps.Keys(values)) {
			if v, _ := values[k].(string); literalSecret(k, v) {
				out = append(out, s.cite(p, mcpLiteral, quoted(k)))
			}
		}
	}

	return out
}

// citeFinding is a High finding of rule id citing lines[from..to]: the block
// when it fits in maxEvidenceLines, else line to alone. from -1 cites no line;
// to -1 cites line from alone.
func citeFinding(id, msg string, p review.Untrusted, lines []textLine, from, to int) review.Finding {
	f := review.Finding{
		RuleID: id, Severity: review.SeverityHigh, Path: p, Line: 0, Message: msg,
		Evidence: review.NewUntrusted(""), Reviewers: nil,
	}

	switch {
	case from < 0:
	case to < from:
		f.Line, f.Evidence = lines[from].N, lines[from].Text
	case to-from < maxEvidenceLines:
		f.Line, f.Evidence = lines[from].N, blockEvidence(lines[from:to+1])
	default:
		f.Line, f.Evidence = lines[to].N, lines[to].Text
	}

	return f
}

// unparsed is the finding for a file in scope that does not parse. It cites
// the first added line, when the diff shows one.
func unparsed(id, msg string, f changeset.File) review.Finding {
	added := addedLines(f)

	first := -1
	if len(added) > 0 {
		first = 0
	}

	return citeFinding(id, msg, f.Path(), added, first, -1)
}

// findText returns the index of the first line from index from holding
// needle, searching line from only after byte col, and the byte offset just
// past the match; -1 when no line holds it.
func findText(lines []textLine, from, col int, needle string) (int, int) {
	for i := max(from, 0); i < len(lines); i++ {
		s := lines[i].Text.Raw()

		start := 0
		if i == from {
			start = min(col, len(s))
		}

		if j := strings.Index(s[start:], needle); j >= 0 {
			return i, start + j + len(needle)
		}
	}

	return -1, 0
}

// quoted is s as JSON writes it, quotes included; bare is the same without
// the quotes, for a value inside a longer string.
func quoted(s string) string {
	var b bytes.Buffer

	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes

	return strings.TrimSuffix(b.String(), "\n")
}

func bare(s string) string {
	q := quoted(s)

	return q[1 : len(q)-1]
}

// decodeJSONC decodes a JSON or JSONC object within maxJSONBytes.
func decodeJSONC(content review.Untrusted) (map[string]any, bool) {
	if content.Len() > maxJSONBytes {
		return nil, false
	}

	var doc map[string]any
	if err := json.Unmarshal(stripJSONC([]byte(content.Raw())), &doc); err != nil || doc == nil {
		return nil, false
	}

	return doc, true
}

// baseJSON is the base branch's file at f's new path, decoded; an empty
// object when f is new, the base has no file there, or it does not parse. A
// rename is compared with what the base holds at the path that runs, never
// with the file git paired it with: a copy in docs/ or examples/ is not
// trusted, so moving it into place makes every server on head new.
func baseJSON(f changeset.File, base Tree) map[string]any {
	if f.Status == changeset.StatusAdded {
		return map[string]any{}
	}

	p := f.NewPath

	content, ok := fileAt(base, p)
	if !ok {
		return map[string]any{}
	}

	doc, ok := decodeJSONC(content)
	if !ok {
		return map[string]any{}
	}

	return doc
}

// objectAt is doc[key] as an object; a missing key is an empty one, any other
// type is not an object.
func objectAt(doc map[string]any, key string) (map[string]any, bool) {
	v, present := doc[key]
	if !present {
		return map[string]any{}, true
	}

	m, ok := v.(map[string]any)

	return m, ok
}

// sameJSON compares two decoded values; Marshal sorts object keys, so equal
// values encode equal.
func sameJSON(a, b any) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)

	return errA == nil && errB == nil && bytes.Equal(x, y)
}

func stringList(v any) []string {
	items, _ := v.([]any)

	out := make([]string, 0, len(items))
	for _, it := range items {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}

	return out
}

// remoteURL returns the server's URL and whether it is remote: it has a URL
// field, or a transport type that only works over the network.
func remoteURL(cfg map[string]any) (string, bool) {
	for _, k := range []string{"url", "serverUrl", "httpUrl"} {
		if s, ok := cfg[k].(string); ok && s != "" {
			return s, true
		}
	}

	switch t, _ := cfg["type"].(string); t {
	case "http", "sse", "streamable-http", "streamableHttp":
		return "", true
	default:
		return "", false
	}
}

// allowedHost reports whether raw is an https URL whose host, lowercase and
// without port or a trailing dot, is one of allow exactly. Plain http to an
// allowed host is still remote: anyone on the path can answer for it.
func allowedHost(raw string, allow []string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}

	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")

	return host != "" && slices.Contains(allow, host)
}

// approves reports whether an auto-approval value approves anything: true, or
// a non-empty list.
func approves(v any) bool {
	switch v := v.(type) {
	case bool:
		return v
	case []any:
		return len(v) > 0
	default:
		return false
	}
}

var (
	// exactSemver is an npm version with no range: 1.2.3, 1.2.3-rc.1.
	exactSemver = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	// exactPEP440 is a Python version with no range or wildcard.
	exactPEP440 = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)*[0-9A-Za-z.+!-]*$`)
	// tokenShape is the prefix of a well-known credential.
	tokenShape = regexp.MustCompile(`^(?:gh[pousr]_|github_pat_|glpat-|sk-|sk_live_|xox[abprs]-|AKIA|ASIA|AIza|npm_|hf_|pypi-)[A-Za-z0-9_-]{8,}`)
)

// unpinnedLaunch returns the package spec of a launcher command (npx, npm
// exec or x, pnpm or yarn dlx, bunx or bun x, uvx, uv tool run, uv run
// --with, pipx run, deno run npm: or jsr:) or the image of docker or podman
// run, and whether it lacks an exact version or a digest. npx is reported
// with or without -y: npm assumes --yes when stdin is not a TTY, as for a
// server an agent starts. The command may hold its arguments ("npx -y pkg"),
// and cmd /c, a shell's -c string, PowerShell's -Command, env, nice, nohup,
// timeout, sudo and stdbuf are read through. A local path is not a package.
func unpinnedLaunch(command string, args []string) (string, bool) {
	return launch(append(strings.Fields(command), args...), 0)
}

// maxUnwrap bounds how many wrapper layers (cmd /c, sh -c, env, nice and
// the like) a launch is read through.
const maxUnwrap = 4

func launch(toks []string, depth int) (string, bool) {
	if len(toks) == 0 || depth > maxUnwrap {
		return "", false
	}

	prog, rest := launcher(strings.Trim(toks[0], `'"`)), toks[1:]

	if inner, ok := unwrap(prog, rest); ok {
		return launch(inner, depth+1)
	}

	spec, pinned := launchSpec(prog, rest)
	if pinned == nil || spec == "" || localPath(spec) {
		return spec, false
	}

	return spec, !pinned(spec)
}

// unwrap is the command cmd /c, cmd /k, a shell's -c, PowerShell's -Command,
// env or a prefix wrapper (nice, nohup, timeout, sudo, stdbuf) runs, split
// into words with their quotes trimmed.
func unwrap(prog string, rest []string) ([]string, bool) {
	switch prog {
	case "env":
		return envCommand(rest)
	case "powershell", "pwsh":
		return psCommand(rest)
	}

	if valued, words, ok := prefixWrapper(prog); ok {
		return prefixCommand(rest, valued, words)
	}

	if len(rest) < 2 {
		return nil, false
	}

	switch prog {
	case "cmd":
		if f := strings.ToLower(rest[0]); f != "/c" && f != "/k" {
			return nil, false
		}
	case "sh", "bash", "zsh", "dash", "ksh":
		if !strings.HasPrefix(rest[0], "-") || strings.HasPrefix(rest[0], "--") || !strings.Contains(rest[0], "c") {
			return nil, false
		}
	default:
		return nil, false
	}

	return splitWords(rest[1:]), true
}

// splitWords splits joined arguments into words with their quotes trimmed.
func splitWords(args []string) []string {
	words := strings.Fields(strings.Join(args, " "))
	for i, w := range words {
		words[i] = strings.Trim(w, `'"`)
	}

	return words
}

// prefixWrapper describes a command that runs the command after its own
// options and words: nice, nohup, timeout (after its duration), sudo and
// stdbuf. valued are the options whose value is the next word; words is how
// many words the wrapper reads before the command.
func prefixWrapper(prog string) ([]string, int, bool) {
	switch prog {
	case "nice":
		return []string{"-n", "--adjustment"}, 0, true
	case "nohup":
		return nil, 0, true
	case "timeout":
		return []string{"-s", "--signal", "-k", "--kill-after"}, 1, true
	case "sudo":
		return []string{
			"-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir",
			"-h", "--host", "-p", "--prompt", "-r", "--role", "-t", "--type",
			"-U", "--other-user", "-T", "--command-timeout",
		}, 0, true
	case "stdbuf":
		return []string{"-i", "-o", "-e", "--input", "--output", "--error"}, 0, true
	default:
		return nil, 0, false
	}
}

// prefixCommand is the command a prefix wrapper runs: what follows its
// options (an option in valued takes the next word; a joined value such as
// -oL or --signal=KILL is one word) and its words. false when no command
// follows.
func prefixCommand(rest, valued []string, words int) ([]string, bool) {
	i := 0
	for ; i < len(rest); i++ {
		a := rest[i]
		if a == "--" {
			i++

			break
		}

		if len(a) < 2 || a[0] != '-' {
			break
		}

		if slices.Contains(valued, a) {
			i++
		}
	}

	if i+words >= len(rest) {
		return nil, false
	}

	return rest[i+words:], true
}

// envCommand is the command env runs: the words after its flags and
// NAME=value settings. -u, -C and their long forms take a value; -S splits
// its value into the command.
func envCommand(rest []string) ([]string, bool) {
	for i := 0; i < len(rest); i++ {
		a := rest[i]

		switch {
		case a == "-S" || a == "--split-string":
			return splitWords(rest[i+1:]), i+1 < len(rest)
		case a == "-u" || a == "--unset" || a == "-C" || a == "--chdir":
			i++
		case strings.HasPrefix(a, "-") || strings.Contains(a, "="):
		default:
			return rest[i:], true
		}
	}

	return nil, false
}

// psCommand is the command PowerShell's -Command (or a prefix of it, -c)
// runs.
func psCommand(rest []string) ([]string, bool) {
	for i, a := range rest {
		f := strings.ToLower(strings.TrimLeft(a, "-/"))
		if f != "" && f != a && len(f) <= len("command") && "command"[:len(f)] == f {
			return splitWords(rest[i+1:]), i+1 < len(rest)
		}
	}

	return nil, false
}

// launchSpec is the package or image a launcher runs and the test of whether
// it is pinned; nil when prog is not a launcher.
func launchSpec(prog string, rest []string) (string, func(string) bool) {
	npmPackage := []string{"-p", "--package"}

	switch prog {
	case "npx":
		return packageArg(rest, npmPackage, []string{"-c", "--call"}), npmPinned
	case "bunx", "pnpx":
		return packageArg(rest, npmPackage, nil), npmPinned
	case "npm", "pnpm", "yarn", "bun":
		i := slices.IndexFunc(rest, func(a string) bool { return !strings.HasPrefix(a, "-") })
		if i < 0 || !fetchVerb(prog, rest) {
			return "", nil
		}

		return packageArg(rest[i+1:], npmPackage, []string{"-c", "--call"}), npmPinned
	case "uvx":
		return packageArg(rest, []string{"--from"}, []string{"--with", "--python", "-p", "--index-url"}), pyPinned
	case "pipx":
		if len(rest) == 0 || rest[0] != "run" {
			return "", nil
		}

		return packageArg(rest[1:], []string{"--spec"}, []string{"--python", "--pip-args"}), pyPinned
	case "uv":
		return uvSpec(rest)
	case "deno":
		return denoSpec(rest)
	case "docker", "podman":
		return containerImage(rest), digestPinned
	default:
		return "", nil
	}
}

// uvSpec is the package uv tool run fetches, or the first package uv run
// --with adds; nil for any other uv command.
func uvSpec(rest []string) (string, func(string) bool) {
	switch {
	case len(rest) > 1 && rest[0] == "tool" && rest[1] == "run":
		return packageArg(rest[2:], []string{"--from"}, []string{"--with", "--python", "-p", "--index-url"}), pyPinned
	case len(rest) > 0 && rest[0] == "run":
		return flagValue(rest[1:], "--with"), pyPinned
	default:
		return "", nil
	}
}

// flagValue is the value of the first flag, as --flag value or --flag=value;
// "" when no argument is the flag.
func flagValue(args []string, flag string) string {
	for i, a := range args {
		if v, ok := strings.CutPrefix(a, flag+"="); ok {
			return v
		}

		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}

	return ""
}

// denoSpec is the npm: or jsr: package deno run runs; nil for a script.
func denoSpec(rest []string) (string, func(string) bool) {
	if len(rest) == 0 || rest[0] != "run" {
		return "", nil
	}

	spec := packageArg(rest[1:], nil, []string{"--config", "-c", "--import-map", "--lock", "--cert", "--env-file"})
	if !strings.HasPrefix(spec, "npm:") && !strings.HasPrefix(spec, "jsr:") {
		return "", nil
	}

	return spec, func(s string) bool { return npmPinned(s[len("npm:"):]) }
}

// containerImage is the image of docker run or docker container run: the
// first argument that is neither a flag nor a flag's value.
func containerImage(args []string) string {
	if len(args) > 0 && args[0] == "container" {
		args = args[1:]
	}

	if len(args) == 0 || args[0] != "run" {
		return ""
	}

	return packageArg(args[1:], nil, []string{
		"-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish", "--name",
		"--network", "--net", "-w", "--workdir", "-u", "--user", "--entrypoint", "-l", "--label",
		"--platform", "--pull", "--add-host", "-m", "--memory", "--cpus", "--cap-add", "--cap-drop",
		"--security-opt", "--tmpfs", "--device", "-h", "--hostname", "--ulimit", "--log-driver",
		"--gpus", "--runtime", "--shm-size", "--ipc", "--pid", "--uts", "--userns", "--cgroupns",
		"--cgroup-parent", "--restart", "--stop-signal", "--stop-timeout", "--dns", "--dns-search",
		"--dns-option", "--label-file", "--log-opt", "--mac-address", "--ip", "--ip6", "--link",
		"--network-alias", "--memory-swap", "--memory-reservation", "--cpu-shares", "-c",
		"--cpuset-cpus", "--cpuset-mems", "--cpu-period", "--cpu-quota", "--blkio-weight",
		"--group-add", "--isolation", "--oom-score-adj", "--pids-limit", "--sysctl", "--storage-opt",
		"--volume-driver", "--volumes-from", "-a", "--attach", "--cidfile", "--expose",
		"--domainname", "--detach-keys", "--annotation", "--health-cmd", "--health-interval",
		"--health-retries", "--health-timeout", "--health-start-period", "--device-cgroup-rule",
	})
}

// digestPinned: an image named by its content digest.
func digestPinned(image string) bool {
	return strings.Contains(image, "@sha256:")
}

// launcher is the program's name without directory or Windows extension.
func launcher(prog string) string {
	base := strings.ToLower(path.Base(strings.ReplaceAll(prog, `\`, "/")))
	for _, ext := range []string{".cmd", ".exe", ".ps1"} {
		base = strings.TrimSuffix(base, ext)
	}

	return base
}

// packageArg is the value of the first package flag, or else the first
// argument that is not a flag. valueFlags take the next argument as theirs.
func packageArg(args, packageFlags, valueFlags []string) string {
	for i, a := range args {
		for _, fl := range packageFlags {
			if v, ok := strings.CutPrefix(a, fl+"="); ok {
				return v
			}

			if a == fl && i+1 < len(args) {
				return args[i+1]
			}
		}
	}

	for i := 0; i < len(args); i++ {
		a := args[i]

		switch {
		case slices.Contains(valueFlags, a), slices.Contains(packageFlags, a):
			i++
		case strings.HasPrefix(a, "-"):
		default:
			return a
		}
	}

	return ""
}

func localPath(spec string) bool {
	return strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") ||
		strings.HasPrefix(spec, "~") || strings.HasPrefix(spec, "file:")
}

// npmPinned: name@1.2.3, scoped or not. A git or URL spec can move.
func npmPinned(spec string) bool {
	at := strings.LastIndex(spec, "@")

	return at > 0 && !strings.Contains(spec[:at], ":") && exactSemver.MatchString(spec[at+1:])
}

// pyPinned: name==1.2.3 or name@1.2.3.
func pyPinned(spec string) bool {
	v, ok := "", false
	if i := strings.Index(spec, "=="); i > 0 {
		v, ok = spec[i+2:], true
	} else if i := strings.LastIndex(spec, "@"); i > 0 {
		v, ok = spec[i+1:], true
	}

	return ok && exactPEP440.MatchString(v)
}

// literalSecret reports whether an env or header value is a literal secret
// rather than a reference: a known token shape, or a long single word under a
// key named like a credential. A value with "${" is a reference (${VAR},
// ${env:VAR}, ${input:id}); one that starts with $ or % or looks like a path
// is not a literal secret either.
func literalSecret(key, value string) bool {
	v := strings.TrimSpace(value)
	if strings.Contains(v, "${") {
		return false
	}

	for _, scheme := range []string{"bearer ", "basic ", "token "} {
		if len(v) > len(scheme) && strings.EqualFold(v[:len(scheme)], scheme) {
			v = strings.TrimSpace(v[len(scheme):])
		}
	}

	if tokenShape.MatchString(v) {
		return true
	}

	if len(v) < 8 || strings.ContainsAny(v, " \t") || strings.ContainsAny(v[:1], "$%./~<") {
		return false
	}

	return credentialKey(key)
}

// credentialKey reports whether a key, split at _ - and ., has a part that
// names a credential.
func credentialKey(key string) bool {
	for _, part := range strings.FieldsFunc(strings.ToLower(key), func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		switch part {
		case "token", "secret", "password", "passwd", "pwd", "key", "apikey", "credential", "credentials",
			"auth", "authorization", "pat", "bearer", "cookie", "session":
			return true
		}
	}

	return false
}
