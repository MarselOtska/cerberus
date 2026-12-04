package rules

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/hmarr/codeowners"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// AGT002ID is the rule ID of AGT-002, agent configuration change.
const AGT002ID = "AGT-002"

// Executable and symlink modes, as git writes them.
const (
	modeExecutable = 0o100755
	modeSymlink    = 0o120000
)

// signal is a kind of capability an added line gives an agent. The order is
// the order the message lists them in.
type signal int

const (
	sigRemote signal = iota
	sigScript
	sigTool
)

func (s signal) label() string {
	switch s {
	case sigRemote:
		return "a remote URL"
	case sigScript:
		return "a script reference"
	case sigTool:
		return "a tool or permission setting"
	default:
		return "a capability"
	}
}

// token is a lower-case string that marks a signal. word is set when the
// string must stand alone: a letter, digit or "_" right before its first
// character or right after its last, when that character is itself one,
// means no match. It keeps "eval" out of "evaluate" and "curl" out of
// "curly". Unbounded tokens still match inside camelCase
// ("dangerouslySkipPermissions").
//
// A token is a word that names a capability wherever it stands. Words that
// are as often plain prose ("the Bash tool", "docker exec", "file
// permissions", "React hooks") count only in the shapes scriptShape and
// toolShape give them.
type token struct {
	text string
	sig  signal
	word bool
}

func tokens() []token {
	return []token{
		{"http://", sigRemote, false},
		{"https://", sigRemote, false},
		{"ftp://", sigRemote, false},
		{"ws://", sigRemote, false},
		{"wss://", sigRemote, false},
		{"ssh://", sigRemote, false},
		{"file://", sigRemote, false},
		{"git@", sigRemote, true},

		{"curl", sigScript, true},
		{"wget", sigScript, true},
		{"powershell", sigScript, true},
		{"pwsh", sigScript, true},
		{"eval", sigScript, true},
		{"npx", sigScript, true},
		{"uvx", sigScript, true},
		{"pipx", sigScript, true},
		{"pip install", sigScript, true},
		{"npm install", sigScript, true},
		{"go run", sigScript, true},
		{"chmod +x", sigScript, false},
		{"base64 -d", sigScript, false},

		{"bash(", sigTool, false},
		{"dangerously", sigTool, false},
		// The permission mode is a value, not a key, so toolShape misses it.
		{"bypasspermissions", sigTool, false},
		{"--yolo", sigTool, false},
		{"approval-mode=yolo", sigTool, false},
		{"approval-mode yolo", sigTool, false},
		{"--full-auto", sigTool, false},
	}
}

var (
	// scriptShape is a shell or interpreter run as a command: "bash -c",
	// "| sh", "exec(", "| iex", "python3 x.py", "node -e", "bun run dev",
	// "bunx x", "docker run". A shell followed by a word runs it only when the
	// word is a path: "bash ./x" runs a script, "use bash for scripts" does
	// not. It matches lower-cased text.
	scriptShape = regexp.MustCompile(`\b(?:ba|z)?sh\s+-c\b|\|\s*(?:ba|z)?sh\b|\bexec\s*\(|\|\s*iex\b|\biex\s*\(|` +
		`\bpython3?\s+\S+\.py\b|\bnode\s+\S+\.js\b|\b(?:deno|bun)\s+run\s+\S|\bruby\s+\S+\.rb\b|` +
		`\b(?:python3?|node|perl|ruby)\s+-[ce]\b|\bdeno\s+eval\b|\bbunx\s|\b(?:pnpm|yarn)\s+dlx\b|` +
		`\bdocker\s+run\b|\b(?:ba|z)?sh\s+\S*/\S*`)

	// listItem is a YAML list item; toolKeyLine is a tool key opening a YAML
	// block, and keyLine any key. A list item names no key of its own, so
	// these find the key it sits under.
	listItem    = regexp.MustCompile(`^\s*-\s+\S`)
	toolKeyLine = regexp.MustCompile(`^\s*(?:-\s+)?["']?(?:` + toolKeys + `)["']?\s*:`)
	keyLine     = regexp.MustCompile(`^\s*(?:-\s+)?["']?[\w.-]+["']?\s*:(?:\s|$)`)

	// toolShape is a permission or tool key written as config: quoted, as a
	// YAML key or list item at the start of a line, assigned, or as a flag.
	// It is case-sensitive, like the configs, so "Tools: Go 1.26" in prose
	// stays out.
	toolShape = regexp.MustCompile(`["'](?:` + toolKeys + `)["']|^\s*(?:-\s+)?(?:` + toolKeys + `)\s*:|` +
		`\b(?:` + toolKeys + `)\s*=|--(?:` + toolKeys + `)\b`)
)

const toolKeys = `permissions|trust|hooks|tools|allowedTools|allowed-tools|allowed_tools|autoApprove|auto_approve|` +
	`alwaysAllow|mcpServers`

// maxParentLines bounds how far up underToolKey looks for a list item's key,
// so a long file costs at most this per added item.
const maxParentLines = 200

// agt002 flags every change to an agent-instruction or MCP config file, so a
// code owner reviews it: these files steer what an agent does with the
// repository. It is High when the change adds a capability, touches the file
// as a whole, or comes from a fork, and Medium for a wording change. head is
// read only to find the key an added list item sits under. Its evidence, an
// added line of an agent file, goes through maskFindings: settings, skill
// scripts and instructions can hold a secret.
func agt002(f changeset.File, added []textLine, head Tree, fork bool, owners codeowners.Ruleset) []review.Finding {
	kind, ok := agentKind(f)
	if !ok {
		return nil
	}

	sigs, at := lineSignals(added, toolListItems(f, head))
	whole := fileSignals(f, kind)

	sev := review.SeverityMedium
	if fork || len(sigs) > 0 || len(whole) > 0 {
		sev = review.SeverityHigh
	}

	line, evidence := 0, review.NewUntrusted("")
	if at >= 0 {
		line, evidence = added[at].N, added[at].Text
	}

	paths := []review.Untrusted{f.Path()}
	if f.Status == changeset.StatusRenamed {
		paths = []review.Untrusted{f.OldPath, f.NewPath}
	}

	reviewers := reviewersFor(owners, paths)

	var msg strings.Builder
	msg.WriteString("Agent configuration changed")

	if len(sigs) > 0 {
		labels := make([]string, 0, len(sigs))
		for _, s := range sigs {
			labels = append(labels, s.label())
		}

		msg.WriteString("; adds " + strings.Join(labels, ", "))
	}

	for _, w := range whole {
		msg.WriteString("; " + w)
	}

	if fork {
		msg.WriteString("; pull request comes from a fork")
	}

	if len(reviewers) == 0 {
		msg.WriteString("; no code owner covers this path")
	}

	out := make([]review.Finding, 0, 1)
	out = append(out, review.Finding{
		RuleID:    AGT002ID,
		Severity:  sev,
		Path:      f.Path(),
		Line:      line,
		Message:   msg.String(),
		Evidence:  evidence,
		Reviewers: reviewers,
	})

	return maskFindings(out, nil)
}

// agentKind is the kind that puts f under AGT-002. A rename is checked on
// both sides: moving AGENTS.md to notes.txt removes the instructions.
func agentKind(f changeset.File) (classify.Kind, bool) {
	for _, p := range []review.Untrusted{f.NewPath, f.OldPath} {
		if p.Len() == 0 {
			continue
		}

		if k := classify.Of(p); k == classify.KindAgentInstructions || k == classify.KindMCPConfig {
			return k, true
		}
	}

	return classify.KindOther, false
}

// lineSignals returns the signals the added lines carry, in label order, and
// the index of the first line with one, else 0, or -1 when nothing is added.
// items are the new-side numbers of added list items under a tool key.
func lineSignals(added []textLine, items map[int]bool) ([]signal, int) {
	var found [sigTool + 1]bool

	at := -1
	toks := tokens()

	for i, l := range added {
		hit := markSignals(withoutFenceInfo(l.Text.Raw()), toks, &found)
		if items[l.N] {
			found[sigTool], hit = true, true
		}

		if hit && at < 0 {
			at = i
		}
	}

	if at < 0 && len(added) > 0 {
		at = 0
	}

	var sigs []signal

	for s, ok := range found {
		if ok {
			sigs = append(sigs, signal(s))
		}
	}

	return sigs, at
}

// markSignals sets found for each signal in line and reports whether it had
// any.
func markSignals(line string, toks []token, found *[sigTool + 1]bool) bool {
	hit := false
	lower := strings.ToLower(line)

	for _, t := range toks {
		if containsToken(lower, t) {
			found[t.sig], hit = true, true
		}
	}

	if scriptPath(lower) || scriptShape.MatchString(lower) {
		found[sigScript], hit = true, true
	}

	if toolShape.MatchString(line) {
		found[sigTool], hit = true, true
	}

	return hit
}

// toolListItems returns the new-side numbers of the added YAML list items that
// sit under a tool key. "+  - Bash" added below an unchanged "allowed-tools:"
// grants a tool, though the line alone names none. The key is looked up in
// Head's copy of the file when there is one, else in the hunk's own lines.
func toolListItems(f changeset.File, head Tree) map[int]bool {
	var full []textLine
	if f.Status != changeset.StatusDeleted {
		if content, ok := fileAt(head, f.NewPath); ok {
			full = splitLines(content)
		}
	}

	items := map[int]bool{}

	for _, h := range f.Hunks {
		var side []textLine // the hunk's new-side lines so far

		for _, l := range h.Lines {
			if l.Kind == changeset.KindDeleted {
				continue
			}

			if l.Kind == changeset.KindAdded && underToolKey(l.Text.Raw(), linesAbove(full, side, l.New)) {
				items[l.New] = true
			}

			side = append(side, textLine{N: l.New, Text: l.Text})
		}
	}

	return items
}

// linesAbove is the file above new-side line n: from full when Head has the
// file, else the hunk's lines so far.
func linesAbove(full, side []textLine, n int) []textLine {
	if full == nil {
		return side
	}

	return full[:min(max(n-1, 0), len(full))]
}

// underToolKey reports whether item is a YAML list item under a tool key. It
// walks up past siblings and deeper lines to each enclosing key in turn, so
// "permissions:" holds the items of its "allow:". At the item's own indent a
// key is its parent too: YAML lets "- Bash" sit flush under "allowed-tools:".
// It stops at a blank line, a line that is not a key, or after
// maxParentLines, where it can no longer tell the lines are YAML.
func underToolKey(item string, above []textLine) bool {
	if !listItem.MatchString(item) {
		return false
	}

	level, compact := indentOf(item), true

	for i := len(above) - 1; i >= 0 && i >= len(above)-maxParentLines; i-- {
		s := above[i].Text.Raw()
		ind := indentOf(s)

		switch {
		case strings.TrimSpace(s) == "":
			return false
		case ind > level, ind == level && (!compact || listItem.MatchString(s)):
			continue
		case toolKeyLine.MatchString(s):
			return true
		case !keyLine.MatchString(s):
			return false
		}

		level, compact = ind, false
	}

	return false
}

func indentOf(s string) int {
	return len(s) - len(strings.TrimLeft(s, " \t"))
}

// withoutFenceInfo drops the opening of a code fence and its language from a
// line: "```bash" says what the block holds, it does not run anything. Text
// after the language is kept.
func withoutFenceInfo(line string) string {
	s := strings.TrimLeft(line, " \t")
	if !strings.HasPrefix(s, "```") && !strings.HasPrefix(s, "~~~") {
		return line
	}

	s = strings.TrimLeft(strings.TrimLeft(s, s[:1]), " \t")
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		return s[i:]
	}

	return ""
}

// containsToken reports whether s holds t, standing alone when t.word is set.
func containsToken(s string, t token) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], t.text)
		if i < 0 {
			return false
		}

		start, end := from+i, from+i+len(t.text)
		if !t.word || (edgeOK(s, start-1, t.text[0]) && edgeOK(s, end, t.text[len(t.text)-1])) {
			return true
		}

		from = start + 1
	}
}

// edgeOK reports whether the byte at s[i], next to a token whose edge byte is
// edge, keeps the token standing alone.
func edgeOK(s string, i int, edge byte) bool {
	return !isWordByte(edge) || i < 0 || i >= len(s) || !isWordByte(s[i])
}

func isWordByte(b byte) bool { return isWordRune(rune(b)) }

func isWordRune(r rune) bool {
	return r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z')
}

// scriptPath reports whether the line names a script or executable by path.
// .py and .js need a directory part, since "Node.js" and "setup.py" in prose
// name a tool or project, not a script to run.
func scriptPath(lower string) bool {
	for _, tok := range strings.FieldsFunc(lower, func(r rune) bool { return !isPathRune(r) }) {
		tok = strings.TrimRight(tok, ".")
		base := path.Base(strings.ReplaceAll(tok, `\`, "/"))
		ext := path.Ext(base)

		if ext == base {
			continue
		}

		switch ext {
		case ".sh", ".bash", ".ps1", ".bat", ".cmd", ".exe":
			return true
		case ".py", ".js":
			if strings.ContainsAny(tok, `/\`) {
				return true
			}
		}
	}

	return false
}

func isPathRune(r rune) bool {
	return isWordRune(r) || strings.ContainsRune(`./\~-`, r)
}

// fileSignals are the signals about f as a whole, in message order.
func fileSignals(f changeset.File, kind classify.Kind) []string {
	var out []string

	switch f.Status {
	case changeset.StatusAdded:
		out = append(out, "file added")
	case changeset.StatusDeleted:
		out = append(out, "file removed")
	case changeset.StatusRenamed:
		out = append(out, "file renamed")
	case changeset.StatusCopied:
		out = append(out, "file copied")
	case changeset.StatusModified:
	}

	if f.NewMode == modeExecutable {
		out = append(out, "executable file")
	}

	if f.NewMode == modeSymlink {
		out = append(out, "symlink")
	}

	// kind may come from the old path of a rename; the label describes the
	// file as it now is.
	switch {
	case kind == classify.KindMCPConfig:
		out = append(out, "MCP server configuration")
	case classify.Of(f.Path()) == classify.KindAgentInstructions && nonMarkdownAgentFile(f.Path().Raw()):
		out = append(out, "non-markdown file in an agent directory")
	}

	return out
}

// nonMarkdownAgentFile: an agent-instruction file that is not markdown is
// settings, a hook or a script in an agent directory (.claude/settings.json),
// which configures what the agent may do rather than describing it. The rules
// files are plain-text instructions and are not counted. They are exempt by
// name: a dot-file such as .claude/.envrc runs code.
func nonMarkdownAgentFile(p string) bool {
	base := path.Base(strings.ToLower(p))

	return !isMarkdown(base, classify.KindAgentInstructions) && !slices.Contains(rulesFiles(), base)
}

func rulesFiles() []string {
	return []string{".cursorrules", ".windsurfrules", ".clinerules", ".roorules", ".goosehints"}
}

// codeownersPaths are where GitHub looks for CODEOWNERS, in its order. It uses
// the first one it finds.
func codeownersPaths() []string {
	return []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"}
}

// loadOwners parses the base branch's CODEOWNERS. It returns nil when there is
// none or it does not parse: AGT-002 then names no reviewers but still fires.
func loadOwners(base Tree) codeowners.Ruleset {
	for _, p := range codeownersPaths() {
		content, ok := fileAt(base, review.NewUntrusted(p))
		if !ok {
			continue
		}

		rules, err := codeowners.ParseFile(strings.NewReader(content.Raw()))
		if err != nil {
			return nil
		}

		// codeowners v1.2.1 indexes past the end of an empty prefix when it
		// matches the pattern "/", which matches nothing on GitHub anyway.
		return slices.DeleteFunc(rules, func(r codeowners.Rule) bool { return r.RawPattern() == "/" })
	}

	return nil
}

// OwnersOf is the owner lookup of the base branch's CODEOWNERS, parsed as
// AGT-002 parses it: the owners on the last rule that matches a path, in the
// file's order. A pull request pseudo-path, an empty path and a path no rule
// owns have none. The override (ADR 0009) uses it, so a code owner is the
// same person for the finding that names them and for the approval.
func OwnersOf(base Tree) func(review.Untrusted) []string {
	owners := loadOwners(base)

	return func(p review.Untrusted) []string {
		if p.Len() == 0 || changeset.IsPseudo(p.Raw()) {
			return nil
		}

		return reviewersFor(owners, []review.Untrusted{p})
	}
}

// reviewersFor returns the owners of each path, in order and without
// repeats. A path matched by a rule with no owners has none: the CODEOWNERS
// author unowned it on purpose.
func reviewersFor(owners codeowners.Ruleset, paths []review.Untrusted) []string {
	var out []string

	for _, p := range paths {
		rule, err := owners.Match(p.Raw())
		if err != nil || rule == nil {
			continue
		}

		for _, o := range rule.Owners {
			if s := o.String(); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}

	return out
}
