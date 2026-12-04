package rules

import (
	"slices"
	"strings"
)

// hookCue is one kind of command AGT-006 reports in a hook. The order is the
// order a message names them in.
type hookCue int

const (
	hookNetwork hookCue = iota
	hookShell
	hookPipe
	hookDecode
	hookPowerShell
	hookFetch
	hookBuilt
	numCues
)

func (c hookCue) label() string {
	switch c {
	case hookNetwork:
		return "network tool"
	case hookShell:
		return "shell or interpreter string, or eval"
	case hookPipe:
		return "pipe into an interpreter"
	case hookDecode:
		return "base64 decoding"
	case hookPowerShell:
		return "PowerShell download, eval or encoded command"
	case hookFetch:
		return "package runner"
	case hookBuilt:
		return "command name built at run time"
	case numCues:
		return "command"
	default:
		return "command"
	}
}

// simpleCommand is one simple command of a hook: its words, lowercased, and
// whether a single '|' feeds it.
type simpleCommand struct {
	words []string
	piped bool
}

// commandSegments splits a command line into simple commands. It is not a shell
// parser: it splits words at blanks, quotes and redirections, and commands at
// ; & | ( ) { } backquotes, quotes and newlines, so the text of sh -c '...'
// or $(...) is read as commands too. A word in quotes can then read as a
// command, which errs toward a finding. It runs in one pass.
func commandSegments(s string) []simpleCommand {
	var (
		out  []simpleCommand
		cur  simpleCommand
		word strings.Builder
	)

	flush := func() {
		if word.Len() > 0 {
			cur.words = append(cur.words, strings.ToLower(word.String()))
			word.Reset()
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]

		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '<' || c == '>':
			flush()
		case strings.IndexByte(";&|(){}`'\"\n", c) >= 0:
			flush()

			if len(cur.words) > 0 {
				out = append(out, cur)
			}

			var piped bool

			i, piped = pipeAt(s, i)
			cur = simpleCommand{words: nil, piped: piped}
		default:
			word.WriteByte(c)
		}
	}

	flush()

	if len(cur.words) > 0 {
		out = append(out, cur)
	}

	return out
}

// pipeAt reads the separator at i: whether it is a single '|', which feeds
// the next command, and the index of its last byte; "||" runs the next
// command only on failure.
func pipeAt(s string, i int) (int, bool) {
	if s[i] != '|' {
		return i, false
	}

	if i+1 < len(s) && s[i+1] == '|' {
		return i + 1, false
	}

	return i, true
}

// commandWord is the index of the word a segment runs, past assignments and
// wrappers such as sudo, env and xargs with their flags; -1 when none.
func commandWord(words []string) int {
	wrapped := false

	for i, w := range words {
		switch {
		case wrapper(w):
			wrapped = true
		case wrapped && strings.HasPrefix(w, "-"):
		case strings.Contains(w, "=") && !strings.HasPrefix(w, "-"):
		default:
			return i
		}
	}

	return -1
}

func wrapper(w string) bool {
	switch w {
	case "sudo", "env", "exec", "nohup", "time", "command", "builtin", "xargs", "then", "do", "else", "if", "while", "until", "!":
		return true
	default:
		return false
	}
}

// program is w as a program name: the last path element of a path, without
// .exe. A URL keeps its path, so https://x.example/curl is not curl.
func program(w string) string {
	if !strings.Contains(w, "://") {
		w = w[strings.LastIndexAny(w, `/\`)+1:]
	}

	return strings.TrimSuffix(w, ".exe")
}

// hookCues returns the cues a hook command holds, in label order. Words
// match whole: curling is not curl. The short names nc, eval, iwr, irm and
// iex match only where a command starts, since they are common words. The
// cues are a heuristic over the text, not a shell: a command can run a
// network tool in a way none of them names.
func hookCues(cmd string) []hookCue {
	var found [numCues]bool

	for _, seg := range commandSegments(cmd) {
		segmentCues(seg, &found)
	}

	if builtName(cmd) {
		found[hookBuilt] = true
	}

	var out []hookCue

	for c, ok := range found {
		if ok {
			out = append(out, hookCue(c))
		}
	}

	return out
}

func segmentCues(seg simpleCommand, found *[numCues]bool) {
	for i, w := range seg.words {
		if c, ok := anywhereCue(w, seg.words[i+1:]); ok {
			found[c] = true
		}
	}

	at := commandWord(seg.words)
	if at < 0 {
		return
	}

	name, rest := program(seg.words[at]), seg.words[at+1:]

	if c, ok := commandCue(name, rest); ok {
		found[c] = true
	}

	if seg.piped && interpreter(name) {
		found[hookPipe] = true
	}
}

// anywhereCue is the cue of word w wherever it stands; rest are the words
// after it in its command.
func anywhereCue(w string, rest []string) (hookCue, bool) {
	if strings.Contains(w, "/dev/tcp/") || strings.Contains(w, "/dev/udp/") {
		return hookNetwork, true
	}

	switch program(w) {
	case "curl", "wget", "wget2", "ncat", "netcat", "socat":
		return hookNetwork, true
	case "invoke-webrequest", "invoke-restmethod", "invoke-expression":
		return hookPowerShell, true
	case "base64":
		if slices.ContainsFunc(rest, decodeFlag) {
			return hookDecode, true
		}
	}

	return 0, false
}

// commandCue is the cue of the program a command runs, with its arguments.
func commandCue(name string, args []string) (hookCue, bool) {
	switch name {
	case "nc":
		return hookNetwork, true
	case "eval":
		return hookShell, true
	case "iwr", "irm", "iex":
		return hookPowerShell, true
	case "powershell", "pwsh":
		if slices.ContainsFunc(args, encodedFlag) {
			return hookPowerShell, true
		}
	case "pnpx", "bunx":
		return hookFetch, true
	case "npx":
		if npxFetch(args) {
			return hookFetch, true
		}
	case "npm", "pnpm", "yarn", "bun":
		if fetchVerb(name, args) {
			return hookFetch, true
		}
	}

	if fl, ok := inlineFlags(name); ok && inlineCode(args, fl) {
		return hookShell, true
	}

	return 0, false
}

// interpFlags are the flags that give a shell or an interpreter its program
// on the command line: the letters of a short flag group and the long names.
// valued are the short letters that take a value, attached or as the next
// word, so the letters after one are its value, not flags. The words are
// lower case by now, so -M and -m are one letter; a letter whose two cases
// differ in kind (perl -I and -i) is left out. A stop letter
// (python -m) ends the flags: the words after it belong to a module.
type interpFlags struct {
	short, valued, stop string
	long                []string
}

func inlineFlags(name string) (interpFlags, bool) {
	switch name {
	case "sh", "bash", "zsh", "dash", "ksh":
		return interpFlags{short: "c", valued: "o", stop: "", long: nil}, true
	case "perl":
		return interpFlags{short: "e", valued: "m", stop: "", long: nil}, true
	case "ruby":
		return interpFlags{short: "e", valued: "cfr", stop: "", long: nil}, true
	case "node":
		return interpFlags{short: "ep", valued: "r", stop: "", long: []string{"--eval", "--print"}}, true
	case "php":
		return interpFlags{short: "rb", valued: "cdzf", stop: "", long: nil}, true
	}

	if python(name) {
		return interpFlags{short: "c", valued: "wx", stop: "m", long: nil}, true
	}

	return interpFlags{short: "", valued: "", stop: "", long: nil}, false
}

// inlineCode reports whether the leading flags of args hold one of the short
// letters, as -c, -lc or -ne do, or one of the long flags. The flags end at
// the first word that is not one or a short flag's value: a script and its
// own arguments.
func inlineCode(args []string, fl interpFlags) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") || a == "-" || a == "--" {
			return false
		}

		if name, ok := strings.CutPrefix(a, "--"); ok {
			name, _, _ = strings.Cut(name, "=")
			if slices.Contains(fl.long, "--"+name) {
				return true
			}

			continue
		}

		code, next, stop := shortGroup(a[1:], fl)
		if code || stop {
			return code
		}

		if next {
			i++
		}
	}

	return false
}

// shortGroup reads the letters of one short flag group up to the first that
// takes a value: whether a letter before it gives code, whether the value
// is the next word (the letter ends the group), and whether the flags stop.
func shortGroup(g string, fl interpFlags) (bool, bool, bool) {
	for j := range len(g) {
		switch {
		case strings.IndexByte(fl.short, g[j]) >= 0:
			return true, false, false
		case strings.IndexByte(fl.stop, g[j]) >= 0:
			return false, false, true
		case strings.IndexByte(fl.valued, g[j]) >= 0:
			return false, j == len(g)-1, false
		}
	}

	return false, false, false
}

// npxFetch reports whether npx is told to fetch a package rather than run a
// local dependency by name: --yes, a --package flag, or a spec with a
// version, a URL or a GitHub owner/repo.
func npxFetch(args []string) bool {
	for _, a := range args {
		switch {
		case a == "-y" || a == "--yes" || a == "-p" || a == "--package" || strings.HasPrefix(a, "--package="):
			return true
		case strings.HasPrefix(a, "-"):
		default:
			return remoteSpec(a)
		}
	}

	return false
}

// remoteSpec reports whether an npm spec names a version (pkg@1, @s/p@x), a
// URL or git host (github:o/r, https://...) or a GitHub owner/repo.
func remoteSpec(spec string) bool {
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "~") {
		return false
	}

	return strings.Contains(spec[1:], "@") || strings.Contains(spec, ":") ||
		(strings.Contains(spec, "/") && !strings.HasPrefix(spec, "@"))
}

// fetchVerb reports whether a package manager's first word that is not a
// flag runs a package it may fetch: npm exec or x, pnpm or yarn dlx, bun x.
func fetchVerb(manager string, args []string) bool {
	i := slices.IndexFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") })
	if i < 0 {
		return false
	}

	switch manager {
	case "npm":
		return args[i] == "exec" || args[i] == "x"
	case "bun":
		return args[i] == "x"
	default:
		return args[i] == "dlx"
	}
}

// decodeFlag is base64's -d, --decode or a short flag group holding d.
func decodeFlag(a string) bool {
	if a == "--decode" {
		return true
	}

	return strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "d")
}

// encodedFlag is a prefix PowerShell accepts for -EncodedCommand: -e, -ec,
// -enc and so on, with - or /.
func encodedFlag(a string) bool {
	f := strings.TrimLeft(a, "-/")
	if f == a || f == "" {
		return false
	}

	const encoded = "encodedcommand"

	return f == "ec" || (len(f) <= len(encoded) && encoded[:len(f)] == f)
}

// interpreter reports whether a piped command reads a program from its input.
func interpreter(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "dash", "ksh", "node", "perl", "ruby", "php":
		return true
	}

	return python(name)
}

// python matches python, python3 and python3.12.
func python(name string) bool {
	rest, ok := strings.CutPrefix(name, "python")

	return ok && strings.Trim(rest, "0123456789.") == ""
}

// builtName reports whether a command's name is built when it runs, so the
// name in the text is not the program: the name is a bare expansion ($C,
// "${C}", a command substitution), an expansion glued to letters
// ($(printf cu)rl, cu${X}rl), or holds a backslash or a quote inside the
// word (c\url, cu”rl). A directory built at run time in front of a literal
// name ($GOPATH/bin/x, "$(npm bin)/eslint") is not a built name, nor is
// "$@", which runs the script's own arguments.
func builtName(cmd string) bool {
	for _, words := range rawCommands(cmd) {
		lower := make([]string, len(words))
		for i, w := range words {
			lower[i] = strings.ToLower(w)
		}

		if at := commandWord(lower); at >= 0 && built(words[at]) {
			return true
		}
	}

	return false
}

// built reports whether the command word w names a program built at run
// time. Only the part after the last slash outside an expansion is the name,
// unless the word may split when it runs, so its slashes may belong to the
// arguments: it holds an unquoted $IFS, or a part between its slashes holds
// an unquoted expansion and is not exactly one ($C$S/x, /usr/bin/$C${S}https:,
// where S holds a space).
func built(w string) bool {
	if splitsOnIFS(w) {
		return true
	}

	slashes, quotes := topSlashes(w)

	start, quote := 0, byte(0)
	for i, at := range slashes {
		if part := w[start:at]; unquotedExpansion(part, quote) && !oneExpansion(part) {
			return true
		}

		start, quote = at+1, quotes[i]
	}

	if len(slashes) == 0 {
		return builtWord(w)
	}

	k := slashes[len(slashes)-1]

	tail := w[k+1:]
	if q := w[:1]; (q == `"` || q == "'") && strings.HasSuffix(tail, q) {
		tail = tail[:len(tail)-1]
	}

	return builtWord(tail)
}

// builtWord reports whether a name with no directory is built at run time.
// A name wholly in one pair of quotes is read without them; single quotes
// keep what they hold literal.
func builtWord(w string) bool {
	if len(w) >= 2 && (w[0] == '"' || w[0] == '\'') && w[len(w)-1] == w[0] &&
		!strings.ContainsAny(w[1:len(w)-1], `"'`) {
		if w[0] == '\'' {
			return false
		}

		w = w[1 : len(w)-1]
	}

	if w == "$@" || w == "$*" {
		return false
	}

	return strings.ContainsAny(w, "$`\\\"'")
}

// splitsOnIFS reports whether w holds $IFS or ${IFS...} outside quotes,
// which splits the word into a command and its arguments when it runs.
func splitsOnIFS(w string) bool {
	var quote byte

	for i := 0; i < len(w); i++ {
		c := w[i]

		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '"' || c == '\'':
			quote = c
		case c == '$' && ifsAt(w[i+1:]):
			return true
		}
	}

	return false
}

// ifsAt reports whether s, the text after a $, names IFS: IFS not followed
// by a name character, or {IFS followed by } or an operator.
func ifsAt(s string) bool {
	if rest, ok := strings.CutPrefix(s, "{IFS"); ok {
		return rest != "" && !isNameByte(rest[0])
	}

	rest, ok := strings.CutPrefix(s, "IFS")

	return ok && (rest == "" || !isNameByte(rest[0]))
}

// isName reports whether s is all variable-name bytes.
func isName(s string) bool {
	for i := range len(s) {
		if !isNameByte(s[i]) {
			return false
		}
	}

	return true
}

// isNameByte reports whether c may continue a shell variable name.
func isNameByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// topSlashes are the indexes of the slashes in w outside a command
// substitution, a parameter expansion or backquotes, and for each the quote
// open at it (0 for none), so the text after it can be read in that quote.
func topSlashes(w string) ([]int, []byte) {
	var (
		at     []int
		quotes []byte
	)

	depth, back, quote := 0, false, byte(0)

	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case c == '\\' && quote != '\'' && i+1 < len(w) && w[i+1] != '/':
			i++
		case c == '`':
			back = !back
		case back:
		case c == '$' && i+1 < len(w) && (w[i+1] == '(' || w[i+1] == '{'):
			depth++
			i++
		case depth > 0 && (c == '(' || c == '{'):
			depth++
		case depth > 0 && (c == ')' || c == '}'):
			depth--
		case depth > 0:
		case c == '"' || c == '\'':
			quote = toggleQuote(quote, c)
		case c == '/':
			at = append(at, i)
			quotes = append(quotes, quote)
		}
	}

	return at, quotes
}

// toggleQuote is the quote open after c, when quote was open before it.
func toggleQuote(quote, c byte) byte {
	switch quote {
	case 0:
		return c
	case c:
		return 0
	default:
		return quote
	}
}

// unquotedExpansion reports whether h, read from inside quote (0 for none),
// holds a $ expansion or backquotes outside quotes.
func unquotedExpansion(h string, quote byte) bool {
	for i := 0; i < len(h); i++ {
		c := h[i]

		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '"' || c == '\'':
			quote = c
		case c == '`':
			return true
		case c == '$' && i+1 < len(h):
			return true
		}
	}

	return false
}

// oneExpansion reports whether h is exactly one expansion: $NAME, a special
// parameter, ${...}, $(...) or `...`.
func oneExpansion(h string) bool {
	switch {
	case strings.HasPrefix(h, "${") || strings.HasPrefix(h, "$("):
		return closeAt(h) == len(h)-1
	case strings.HasPrefix(h, "`"):
		return strings.IndexByte(h[1:], '`') == len(h)-2
	case strings.HasPrefix(h, "$") && len(h) > 1:
		return isName(h[1:]) || len(h) == 2 && strings.IndexByte("@*#?$!-", h[1]) >= 0
	}

	return false
}

// closeAt is the index of the brace or parenthesis that closes the one at
// h[1]; -1 when it is not closed.
func closeAt(h string) int {
	depth := 0

	for i := 1; i < len(h); i++ {
		switch h[i] {
		case '(', '{':
			depth++
		case ')', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}

	return -1
}

// rawCommands splits a command line into simple commands of words, keeping
// each word's quotes and backslashes. Quotes, backslashes and $( ) join
// words and hide separators; commands end at ; & | and newlines outside
// them.
func rawCommands(s string) [][]string {
	var (
		out   [][]string
		cur   []string
		word  strings.Builder
		quote byte
		depth int
	)

	flush := func() {
		if word.Len() > 0 {
			cur = append(cur, word.String())
			word.Reset()
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]

		switch {
		case quote == '\'':
			quote = closeQuote(quote, c)
			word.WriteByte(c)
		case c == '\\' && i+1 < len(s):
			// A backslash keeps the next byte, outside quotes or in double ones.
			word.WriteString(s[i : i+2])
			i++
		case quote != 0:
			quote = closeQuote(quote, c)
			word.WriteByte(c)
		case c == '\'' || c == '"':
			quote = c
			word.WriteByte(c)
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			// A command substitution is one word, whatever it holds.
			depth++
			word.WriteString("$(")
			i++
		case depth > 0:
			depth += nesting(c)
			word.WriteByte(c)
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		case strings.IndexByte(";&|\n", c) >= 0:
			flush()

			out = append(out, cur)
			cur = nil
		default:
			word.WriteByte(c)
		}
	}

	flush()

	return append(out, cur)
}

func closeQuote(quote, c byte) byte {
	if c == quote {
		return 0
	}

	return quote
}

// nesting is how c changes the depth of parentheses: 1 opens, -1 closes.
func nesting(c byte) int {
	switch c {
	case '(':
		return 1
	case ')':
		return -1
	default:
		return 0
	}
}
