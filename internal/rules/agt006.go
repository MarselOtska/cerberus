package rules

import (
	"cmp"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// AGT006ID is the rule ID of AGT-006, hooks that run network or shell
// commands.
const AGT006ID = "AGT-006"

const (
	hookPrefix = "Hook runs network or shell commands: "
	hookParse  = "Hook configuration: file could not be parsed"
)

// maxYAMLBytes caps a lefthook file, as config.MaxBytes caps .cerberus.yaml.
const maxYAMLBytes = 64 << 10

// hookSource is a kind of file whose commands run without a prompt: on a
// tool call, a git hook, npm install or opening a dev container.
type hookSource int

const (
	hookNone hookSource = iota
	hookClaude
	hookLefthook
	hookHusky
	hookPackage
	hookDevcontainer
)

func hookSourceOf(p string) hookSource {
	base, dir := path.Base(p), path.Dir(p)

	switch {
	case endsWith(p, ".claude/settings.json") || endsWith(p, ".claude/settings.local.json"):
		return hookClaude
	case base == "lefthook.yml" || base == "lefthook.yaml" || base == ".lefthook.yml":
		return hookLefthook
	case (strings.HasPrefix(p, ".husky/") || strings.Contains(p, "/.husky/")) && !strings.Contains(p, ".husky/_/"):
		return hookHusky
	case base == "package.json":
		return hookPackage
	case base == ".devcontainer.json",
		base == "devcontainer.json" && (path.Base(dir) == ".devcontainer" || path.Base(path.Dir(dir)) == ".devcontainer"):
		return hookDevcontainer
	default:
		return hookNone
	}
}

// endsWith reports whether p is suffix or ends with "/"+suffix.
func endsWith(p, suffix string) bool {
	return p == suffix || strings.HasSuffix(p, "/"+suffix)
}

// hookCmd is one hook command: where in the file it runs (an event, a
// script or a key), its text, the elements of an array form, and the head
// lines that show it as indexes into the file's lines; at is -1 when no line
// was found, to -1 when the line at alone shows it.
type hookCmd struct {
	loc, text string
	elems     []string
	at, to    int
}

// agt006 reports hooks the change adds or changes that run a network tool,
// a shell string, eval, a pipe into an interpreter, base64 decoding or
// PowerShell download, eval or encoded commands. A hook the change only
// removes is not a finding. High. A file in scope that does not parse is one
// finding.
func agt006(f changeset.File, base, head Tree) []review.Finding {
	src := hookSourceOf(f.NewPath.Raw())
	if src == hookNone || f.Status == changeset.StatusDeleted {
		return nil
	}

	if src == hookHusky {
		return huskyFindings(f, head)
	}

	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	lines := splitLines(content)

	cmds, ok := hookCommands(src, content, lines)
	if !ok {
		return []review.Finding{unparsed(AGT006ID, hookParse, f)}
	}

	before := map[[2]string]bool{}
	for _, c := range baseHooks(src, f, base) {
		before[[2]string{c.loc, c.text}] = true
	}

	var out []review.Finding

	for _, c := range cmds {
		key := [2]string{c.loc, c.text}

		cues := hookCues(c.text)
		if before[key] || len(cues) == 0 {
			continue
		}

		before[key] = true // one finding for a command listed twice
		fd := citeFinding(AGT006ID, hookMessage(cues), f.Path(), lines, c.at, c.to)
		out = append(out, fd)
	}

	slices.SortStableFunc(out, func(a, b review.Finding) int { return cmp.Compare(a.Line, b.Line) })

	return out
}

func hookMessage(cues []hookCue) string {
	labels := make([]string, 0, len(cues))
	for _, c := range cues {
		labels = append(labels, c.label())
	}

	return hookPrefix + strings.Join(labels, ", ")
}

// huskyFindings reads a husky script line by line: each added line that is
// not a comment is a command. A script renamed or copied in from another path
// was not this hook before, so every line of it counts as added.
func huskyFindings(f changeset.File, head Tree) []review.Finding {
	lines := addedLines(f)

	if movedIn(f) {
		content, ok := fileAt(head, f.NewPath)
		if !ok {
			return nil
		}

		lines = splitLines(content)
	}

	var out []review.Finding

	for _, l := range lines {
		s := strings.TrimSpace(l.Text.Raw())
		if strings.HasPrefix(s, "#") {
			continue
		}

		if cues := hookCues(s); len(cues) > 0 {
			out = append(out, citeFinding(AGT006ID, hookMessage(cues), f.Path(), []textLine{l}, 0, -1))
		}
	}

	return out
}

// movedIn reports whether git paired f with a file at another path.
func movedIn(f changeset.File) bool {
	return (f.Status == changeset.StatusRenamed || f.Status == changeset.StatusCopied) &&
		f.OldPath.Len() > 0 && f.OldPath.Raw() != f.NewPath.Raw()
}

// baseHooks are the commands of the base side of f; none when the file is
// new, missing or does not parse, or git paired it with a file that is not a
// hook file of the same kind, so every head command counts as added.
func baseHooks(src hookSource, f changeset.File, base Tree) []hookCmd {
	p := f.OldPath
	if p.Len() == 0 {
		p = f.NewPath
	}

	if f.Status == changeset.StatusAdded || hookSourceOf(p.Raw()) != src {
		return nil
	}

	content, ok := fileAt(base, p)
	if !ok {
		return nil
	}

	cmds, _ := hookCommands(src, content, splitLines(content))

	return cmds
}

// hookCommands reads the commands of a hook file; false when it does not
// parse, or the key that holds its hooks is not what the tool reads.
func hookCommands(src hookSource, content review.Untrusted, lines []textLine) ([]hookCmd, bool) {
	if src == hookLefthook {
		return lefthookCommands(content, lines)
	}

	doc, ok := decodeJSONC(content)
	if !ok {
		return nil, false
	}

	var raw []hookCmd

	switch src {
	case hookClaude:
		raw, ok = claudeHooks(doc)
	case hookPackage:
		raw, ok = packageScripts(doc)
	case hookDevcontainer:
		raw, ok = devcontainerCommands(doc)
	case hookNone, hookLefthook, hookHusky:
		return nil, false
	}

	for i := range raw {
		raw[i].at, raw[i].to = jsonSpan(lines, raw[i])
	}

	return raw, ok
}

// jsonSpan finds a command in the head lines: its text as a JSON string, or
// for an array form the lines from its first to its last element.
func jsonSpan(lines []textLine, c hookCmd) (int, int) {
	if len(c.elems) == 0 {
		at, _ := findText(lines, 0, 0, quoted(c.text))

		return at, -1
	}

	at, col := findText(lines, 0, 0, quoted(c.elems[0]))
	if at < 0 {
		return -1, -1
	}

	to, _ := findText(lines, at, col, quoted(c.elems[len(c.elems)-1]))

	return at, max(to, at)
}

// claudeHooks reads hooks.<event>[].hooks[].command of Claude Code settings.
// Entries of another shape are not hooks Claude Code runs and are skipped.
func claudeHooks(doc map[string]any) ([]hookCmd, bool) {
	events, ok := objectAt(doc, "hooks")
	if !ok {
		return nil, false
	}

	var out []hookCmd

	for _, event := range slices.Sorted(maps.Keys(events)) {
		groups, _ := events[event].([]any)
		for _, g := range groups {
			group, _ := g.(map[string]any)
			hooks, _ := group["hooks"].([]any)

			for _, h := range hooks {
				hook, _ := h.(map[string]any)
				if text, ok := hook["command"].(string); ok {
					out = append(out, hookCmd{loc: "hooks." + event, text: text, elems: nil, at: -1, to: -1})
				}
			}
		}
	}

	return out, true
}

// lifecycleScripts are the package.json scripts npm, pnpm and yarn run on
// install, publish or a git dependency's prepare without being asked.
func lifecycleScripts() []string {
	return []string{"preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare"}
}

func packageScripts(doc map[string]any) ([]hookCmd, bool) {
	scripts, ok := objectAt(doc, "scripts")
	if !ok {
		return nil, false
	}

	var out []hookCmd

	for _, name := range lifecycleScripts() {
		if text, ok := scripts[name].(string); ok {
			out = append(out, hookCmd{loc: name, text: text, elems: nil, at: -1, to: -1})
		}
	}

	return out, true
}

// devcontainerKeys are the lifecycle commands of devcontainer.json.
func devcontainerKeys() []string {
	return []string{
		"initializeCommand", "onCreateCommand", "updateContentCommand",
		"postCreateCommand", "postStartCommand", "postAttachCommand",
	}
}

// devcontainerCommands reads each lifecycle command in its string form, its
// array form (one command, its arguments joined by spaces) or its object
// form (named commands, each a string or an array).
func devcontainerCommands(doc map[string]any) ([]hookCmd, bool) {
	var out []hookCmd

	for _, key := range devcontainerKeys() {
		if named, ok := doc[key].(map[string]any); ok {
			for _, name := range slices.Sorted(maps.Keys(named)) {
				out = appendCommand(out, key+"."+name, named[name])
			}

			continue
		}

		out = appendCommand(out, key, doc[key])
	}

	return out, true
}

func appendCommand(out []hookCmd, loc string, v any) []hookCmd {
	switch c := v.(type) {
	case string:
		return append(out, hookCmd{loc: loc, text: c, elems: nil, at: -1, to: -1})
	case []any:
		elems := stringList(c)
		if len(elems) == 0 {
			return out
		}

		return append(out, hookCmd{loc: loc, text: strings.Join(elems, " "), elems: elems, at: -1, to: -1})
	default:
		return out
	}
}

// lefthookCommands reads every run: value of a lefthook file, wherever it
// nests (commands, scripts, jobs). An alias is read as the anchor it names.
// The lines are those of the run key through the end of its value.
func lefthookCommands(content review.Untrusted, lines []textLine) ([]hookCmd, bool) {
	if content.Len() > maxYAMLBytes {
		return nil, false
	}

	file, err := parser.ParseBytes([]byte(content.Raw()), 0)
	if err != nil {
		return nil, false
	}

	v := &runVisitor{anchors: map[string]ast.Node{}, runs: nil}
	for _, doc := range file.Docs {
		ast.Walk(v, doc)
	}

	var out []hookCmd

	for _, run := range v.runs {
		text, ok := scalarText(v.resolve(run.Value))
		if !ok {
			continue
		}

		tok := run.Key.GetToken()
		at, to := yamlSpan(lines, tok.Position.Line-1, tok.Position.Column-1)
		out = append(out, hookCmd{loc: "run", text: text, elems: nil, at: at, to: to})
	}

	return out, true
}

// yamlSpan is the lines of a value whose key is on line at, column col: the
// key's line and every line after it that is blank or indented past col,
// trailing blank lines left out. -1 when at is not a line.
func yamlSpan(lines []textLine, at, col int) (int, int) {
	if at < 0 || at >= len(lines) {
		return -1, -1
	}

	to := at

	for i := at + 1; i < len(lines); i++ {
		s := lines[i].Text.Raw()

		trimmed := strings.TrimLeft(s, " ")
		if trimmed == "" {
			continue
		}

		if len(s)-len(trimmed) <= col {
			break
		}

		to = i
	}

	return at, to
}

// runVisitor collects the run: pairs and the anchors of a YAML document.
type runVisitor struct {
	anchors map[string]ast.Node
	runs    []*ast.MappingValueNode
}

func (v *runVisitor) Visit(n ast.Node) ast.Visitor {
	switch m := n.(type) {
	case *ast.AnchorNode:
		if m.Name != nil {
			v.anchors[m.Name.String()] = m.Value
		}
	case *ast.MappingValueNode:
		if k, ok := m.Key.(*ast.StringNode); ok && k.Value == "run" {
			v.runs = append(v.runs, m)
		}
	}

	return v
}

// resolve follows an anchor or an alias to the value it holds, a few steps at
// most.
func (v *runVisitor) resolve(n ast.Node) ast.Node {
	for range 4 {
		switch m := n.(type) {
		case *ast.AnchorNode:
			n = m.Value
		case *ast.AliasNode:
			if m.Value == nil {
				return nil
			}

			n = v.anchors[m.Value.String()]
		default:
			return n
		}
	}

	return n
}

// scalarText is the text of a string scalar, plain, quoted or a block.
func scalarText(n ast.Node) (string, bool) {
	switch m := n.(type) {
	case *ast.StringNode:
		return m.Value, true
	case *ast.LiteralNode:
		if m.Value == nil {
			return "", false
		}

		return m.Value.Value, true
	default:
		return "", false
	}
}
