package rules

import (
	"cmp"
	"maps"
	"math"
	"path"
	"slices"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// AGT006ID is the rule ID of AGT-006, hooks that run network or shell
// commands.
const AGT006ID = "AGT-006"

const (
	hookPrefix = "Hook runs network or shell commands: "
	hookParse  = "Hook configuration: file could not be parsed"
	hookScript = "Hook configuration: runs a lefthook script this change does not include, " +
		"so the script could not be checked"
	hookOmitted = "Hook script: more than 50 lines run network or shell commands; " +
		"the rest of the file is not reported"
	hookUnchecked = "Hook configuration: the file uses a form this rule does not read " +
		"(symbolic link, TOML, YAML tag, repeated anchor, alias or merge key, nesting deeper than 64 levels, " +
		"more than 5,000 YAML tokens, " +
		"a top-level key " +
		"that is not a git hook such as templates, rc, source_dir, lefthook, extends or remotes, " +
		"or too many hooks), so its hooks could not be fully checked"
)

// maxHooks caps the commands read from one file; past it the file is
// reported as unchecked instead of scanned.
const maxHooks = 256

// maxScriptFindings caps the findings of one script; the first cue line past
// it is one more finding, hookOmitted, and the rest of the file is not read.
// hookOmitted names the number, so the two change together.
const maxScriptFindings = 50

// hookRead is how a hook file read went.
type hookRead int

const (
	readOK hookRead = iota
	readUnparsed
	readUnchecked
)

// hookSource is a kind of file whose commands run without a prompt: on a
// tool call, a git hook, npm install or opening a dev container.
type hookSource int

const (
	hookNone hookSource = iota
	hookClaude
	hookLefthook
	hookLefthookJSON
	hookLefthookTOML
	hookHusky
	hookLefthookScript
	hookPackage
	hookDevcontainer
)

// hookSourceOf is the kind of hook file at p. Names compare without case: on
// macOS and Windows the tools open them whatever their case.
func hookSourceOf(p string) hookSource {
	p = strings.ToLower(p)
	base, dir := path.Base(p), path.Dir(p)

	if src := lefthookSourceOf(base); src != hookNone {
		return src
	}

	switch {
	case endsWith(p, ".claude/settings.json") || endsWith(p, ".claude/settings.local.json"):
		return hookClaude
	case (strings.HasPrefix(p, ".husky/") || strings.Contains(p, "/.husky/")) && !strings.Contains(p, ".husky/_/"):
		return hookHusky
	case lefthookScript(p):
		return hookLefthookScript
	case base == "package.json":
		return hookPackage
	case base == ".devcontainer.json",
		base == "devcontainer.json" && (path.Base(dir) == ".devcontainer" || path.Base(path.Dir(dir)) == ".devcontainer"):
		return hookDevcontainer
	default:
		return hookNone
	}
}

// lefthookSourceOf matches every name lefthook loads: lefthook or
// lefthook-local, with or without a leading dot, as YAML, JSON or TOML.
func lefthookSourceOf(base string) hookSource {
	name, ext, _ := strings.Cut(strings.TrimPrefix(base, "."), ".")
	if name != "lefthook" && name != "lefthook-local" {
		return hookNone
	}

	switch ext {
	case "yml", "yaml":
		return hookLefthook
	case "json", "jsonc":
		return hookLefthookJSON
	case "toml":
		return hookLefthookTOML
	default:
		return hookNone
	}
}

// lefthookScript reports whether p is a script lefthook runs from its
// default source_dir or source_dir_local: a file at any depth under
// .lefthook/<hook>/ or .lefthook-local/<hook>/. p is lower case.
func lefthookScript(p string) bool {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if (s == ".lefthook" || s == ".lefthook-local") && len(segs)-i >= 3 {
			return true
		}
	}

	return false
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
	// script is <hook>/<file> for a lefthook script entry, else empty.
	script string
}

// agt006 reports hooks the change adds or changes that run a network tool,
// a shell string, eval, a pipe into an interpreter, base64 decoding or
// PowerShell download, eval or encoded commands. A hook the change only
// removes is not a finding. High. A file in scope that does not parse is one
// finding, and so is one this rule cannot fully read: a symbolic link, TOML,
// a lefthook form it does not model, or more than maxHooks commands. Every
// finding's evidence goes through maskFindings here, so a hook line never
// shows a secret it carries (curl -H 'Authorization: Bearer ...').
func agt006(f changeset.File, base, head Tree, changed pathSet) []review.Finding {
	fs := hookFindings(f, base, head, changed)
	if len(fs) == 0 {
		return nil
	}

	return maskFindings(fs, hookSecrets(f, head))
}

// hookByteCap is the size past which src's parser does not read a file:
// that file is one "could not be checked" finding, masked line by line, so
// hookSecrets need not read it either. Hook scripts have no parser cap.
func hookByteCap(src hookSource) int {
	switch src {
	case hookLefthook, hookLefthookJSON, hookLefthookTOML:
		return maxYAMLBytes
	case hookClaude, hookPackage, hookDevcontainer:
		return maxJSONBytes
	case hookNone, hookHusky, hookLefthookScript:
	}

	return math.MaxInt
}

// hookSecrets are the secrets in the hook file at f's path, read with each
// line that ends in a backslash joined to the next, so a value on a
// continuation line is hidden even where its flag or header (--password \,
// X-Api-Key: \) is only on the line before.
func hookSecrets(f changeset.File, head Tree) map[string]bool {
	content, ok := fileAt(head, f.NewPath)
	if !ok || content.Len() > hookByteCap(hookSourceOf(f.NewPath.Raw())) {
		return nil
	}

	known := map[string]bool{}
	text := strings.ReplaceAll(strings.ReplaceAll(content.Raw(), "\r\n", "\n"), "\\\n", " ")

	for _, line := range strings.Split(text, "\n") {
		hide, _ := lineSecrets(line, nil, -1)
		for _, h := range hide {
			known[h.Raw()] = true
		}
	}

	return known
}

// hookFindings are agt006's findings, unmasked.
func hookFindings(f changeset.File, base, head Tree, changed pathSet) []review.Finding {
	src := hookSourceOf(f.NewPath.Raw())
	if src == hookNone || f.Status == changeset.StatusDeleted {
		return nil
	}

	if f.NewMode == modeSymlink {
		return []review.Finding{unparsed(AGT006ID, hookUnchecked, f)}
	}

	if src == hookHusky || src == hookLefthookScript {
		return scriptFindings(f, head)
	}

	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	lines := splitLines(content)

	cmds, read, form := hookCommands(src, content, lines)

	switch read {
	case readUnparsed:
		return []review.Finding{unparsed(AGT006ID, hookParse, f)}
	case readUnchecked:
		if form >= 0 {
			return []review.Finding{citeFinding(AGT006ID, hookUnchecked, f.Path(), lines, form, -1)}
		}

		return []review.Finding{unparsed(AGT006ID, hookUnchecked, f)}
	case readOK:
	}

	before := map[[2]string]bool{}
	for _, c := range baseHooks(src, f, base) {
		before[[2]string{c.loc, c.text}] = true
	}

	var out []review.Finding

	for _, c := range cmds {
		key := [2]string{c.loc, c.text}
		if before[key] {
			continue
		}

		before[key] = true // one finding for a command listed twice
		out = append(out, cmdFindings(f, c, lines, head, changed)...)
	}

	slices.SortStableFunc(out, func(a, b review.Finding) int { return cmp.Compare(a.Line, b.Line) })

	return dedupe(out)
}

// cmdFindings are the findings of one added or changed hook command: its
// cues, or for a lefthook script entry those of the script it names.
func cmdFindings(f changeset.File, c hookCmd, lines []textLine, head Tree, changed pathSet) []review.Finding {
	if c.script != "" {
		return scriptEntry(f, c, lines, head, changed)
	}

	cues := hookCues(c.text)
	if len(cues) == 0 {
		return nil
	}

	return []review.Finding{citeFinding(AGT006ID, hookMessage(cues), f.Path(), lines, c.at, c.to)}
}

func hookMessage(cues []hookCue) string {
	labels := make([]string, 0, len(cues))
	for _, c := range cues {
		labels = append(labels, c.label())
	}

	return hookPrefix + strings.Join(labels, ", ")
}

// scriptFindings reads a husky or lefthook script line by line: each added
// line that is not a comment is a command. A script renamed or copied in from
// another path was not this hook before, and one changed with no added line
// (a removed line, a mode change) no longer runs what the base ran, so every
// line of either counts as added.
func scriptFindings(f changeset.File, head Tree) []review.Finding {
	lines := addedLines(f)

	if movedIn(f) || (len(lines) == 0 && f.Status == changeset.StatusModified) {
		content, ok := fileAt(head, f.NewPath)
		if !ok {
			return nil
		}

		lines = splitLines(content)
	}

	return scriptLines(f.Path(), lines)
}

// scriptLines are the findings of a script's lines: each that is not a
// comment and holds a cue, up to maxScriptFindings, then one for the rest.
func scriptLines(p review.Untrusted, lines []textLine) []review.Finding {
	var out []review.Finding

	for _, l := range lines {
		s := strings.TrimSpace(l.Text.Raw())
		if strings.HasPrefix(s, "#") {
			continue
		}

		cues := hookCues(s)
		if len(cues) == 0 {
			continue
		}

		if len(out) == maxScriptFindings {
			return append(out, citeFinding(AGT006ID, hookOmitted, p, []textLine{l}, 0, -1))
		}

		out = append(out, citeFinding(AGT006ID, hookMessage(cues), p, []textLine{l}, 0, -1))
	}

	return out
}

// pathSet holds the paths a change adds or keeps, lower case, each mapped
// to its path as written.
type pathSet map[string]review.Untrusted

// changedPaths is the set of paths the diff adds, changes or keeps.
func changedPaths(d changeset.Diff) pathSet {
	out := pathSet{}

	for _, f := range d.Files {
		if f.Status != changeset.StatusDeleted {
			out[strings.ToLower(f.NewPath.Raw())] = f.NewPath
		}
	}

	return out
}

// scriptEntry checks an added or changed lefthook script entry against the
// file it names, under .lefthook/ or .lefthook-local/ beside the config: a
// file the change includes is read whole, since the entry may make all of
// it run; when the change includes neither, the script could not be
// checked.
func scriptEntry(f changeset.File, c hookCmd, lines []textLine, head Tree, changed pathSet) []review.Finding {
	dir := path.Dir(strings.ToLower(f.NewPath.Raw()))

	var out []review.Finding

	found := false

	for _, src := range []string{".lefthook", ".lefthook-local"} {
		p, ok := changed[path.Join(dir, src, strings.ToLower(c.script))]
		if !ok {
			continue
		}

		found = true

		if content, ok := fileAt(head, p); ok {
			out = append(out, scriptLines(p, splitLines(content))...)
		}
	}

	if !found {
		return []review.Finding{citeFinding(AGT006ID, hookScript, f.Path(), lines, c.at, -1)}
	}

	return out
}

// movedIn reports whether git paired f with a file at another path.
func movedIn(f changeset.File) bool {
	return (f.Status == changeset.StatusRenamed || f.Status == changeset.StatusCopied) &&
		f.OldPath.Len() > 0 && f.OldPath.Raw() != f.NewPath.Raw()
}

// baseHooks are the commands of the base branch's file at f's new path;
// none when f is new, the base has no file there, or it does not parse. A
// rename is compared with what the base holds at the path that runs, never
// with the file git paired it with, so moving a copy from docs/ or examples/
// into place makes every head command added.
func baseHooks(src hookSource, f changeset.File, base Tree) []hookCmd {
	if f.Status == changeset.StatusAdded {
		return nil
	}

	p := f.NewPath

	content, ok := fileAt(base, p)
	if !ok {
		return nil
	}

	cmds, _, _ := hookCommands(src, content, splitLines(content))

	return cmds
}

// hookCommands reads the commands of a hook file: unparsed when it does not
// parse or the key that holds its hooks is not what the tool reads,
// unchecked when it is a form the rule does not read in full or holds more
// than maxHooks commands. For an unchecked lefthook file the int is the
// index of the line holding the first form it does not read, else -1.
func hookCommands(src hookSource, content review.Untrusted, lines []textLine) ([]hookCmd, hookRead, int) {
	switch src {
	case hookLefthook:
		return capHooks(lefthookCommands(content, lines))
	case hookLefthookJSON:
		// JSON is YAML; comments and trailing commas become spaces first.
		if content.Len() > maxYAMLBytes {
			return nil, readUnparsed, -1
		}

		return capHooks(lefthookCommands(review.NewUntrusted(string(stripJSONC([]byte(content.Raw())))), lines))
	case hookNone, hookHusky, hookLefthookScript, hookClaude, hookPackage, hookDevcontainer, hookLefthookTOML:
	}

	cmds, read := readHooks(src, content, lines)

	return capHooks(cmds, read, -1)
}

// capHooks makes a read of more than maxHooks commands unchecked.
func capHooks(cmds []hookCmd, read hookRead, form int) ([]hookCmd, hookRead, int) {
	if read == readOK && len(cmds) > maxHooks {
		return nil, readUnchecked, -1
	}

	return cmds, read, form
}

func readHooks(src hookSource, content review.Untrusted, lines []textLine) ([]hookCmd, hookRead) {
	if src == hookLefthookTOML {
		return nil, readUnchecked
	}

	doc, ok := decodeJSONC(content)
	if !ok {
		return nil, readUnparsed
	}

	var raw []hookCmd

	switch src {
	case hookClaude:
		raw, ok = claudeHooks(doc)
	case hookPackage:
		raw, ok = packageScripts(doc)
	case hookDevcontainer:
		raw, ok = devcontainerCommands(doc)
	case hookNone, hookLefthook, hookLefthookJSON, hookLefthookTOML, hookHusky, hookLefthookScript:
		return nil, readUnparsed
	}

	if !ok {
		return nil, readUnparsed
	}

	idx := stringLines(lines)
	for i := range raw {
		raw[i].at, raw[i].to = jsonSpan(idx, raw[i])
	}

	return raw, readOK
}

// jsonSpan finds a command in the head lines through the file's string
// index: its text as a JSON string, or for an array form the lines from its
// first to its last element.
func jsonSpan(idx map[string][]int, c hookCmd) (int, int) {
	if len(c.elems) == 0 {
		return firstFrom(idx[quoted(c.text)], 0), -1
	}

	at := firstFrom(idx[quoted(c.elems[0])], 0)
	if at < 0 {
		return -1, -1
	}

	return at, max(firstFrom(idx[quoted(c.elems[len(c.elems)-1])], at), at)
}

// claudeHooks reads hooks.<event>[].hooks[].command of Claude Code settings,
// then the helper and status line commands Claude Code runs on its own.
// Entries of another shape are not hooks Claude Code runs and are skipped.
func claudeHooks(doc map[string]any) ([]hookCmd, bool) {
	events, ok := objectAt(doc, "hooks")
	if !ok {
		return nil, false
	}

	out := claudeHelpers(doc)

	for _, event := range slices.Sorted(maps.Keys(events)) {
		groups, _ := events[event].([]any)
		for _, g := range groups {
			group, _ := g.(map[string]any)
			hooks, _ := group["hooks"].([]any)

			for _, h := range hooks {
				hook, _ := h.(map[string]any)
				if text, ok := hook["command"].(string); ok {
					out = append(out, hookCmd{loc: "hooks." + event, text: text, elems: nil, at: -1, to: -1, script: ""})
				}
			}
		}
	}

	return out, true
}

// claudeHelpers are the shell commands Claude Code settings run to get a key
// or credentials and to draw the status line.
func claudeHelpers(doc map[string]any) []hookCmd {
	var out []hookCmd

	for _, key := range []string{"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"} {
		if text, ok := doc[key].(string); ok {
			out = append(out, hookCmd{loc: key, text: text, elems: nil, at: -1, to: -1, script: ""})
		}
	}

	status, _ := doc["statusLine"].(map[string]any)
	if text, ok := status["command"].(string); ok {
		out = append(out, hookCmd{loc: "statusLine.command", text: text, elems: nil, at: -1, to: -1, script: ""})
	}

	return out
}

// lifecycleScripts are the package.json scripts npm, pnpm and yarn run on
// install, pack, publish or a git dependency's prepare without being asked.
func lifecycleScripts() []string {
	return []string{
		"preinstall", "install", "postinstall", "prepare", "prepublish", "preprepare", "postprepare",
		"prepack", "postpack", "pnpm:devPreinstall",
	}
}

func packageScripts(doc map[string]any) ([]hookCmd, bool) {
	scripts, ok := objectAt(doc, "scripts")
	if !ok {
		return nil, false
	}

	var out []hookCmd

	for _, name := range lifecycleScripts() {
		if text, ok := scripts[name].(string); ok {
			out = append(out, hookCmd{loc: name, text: text, elems: nil, at: -1, to: -1, script: ""})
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
		return append(out, hookCmd{loc: loc, text: c, elems: nil, at: -1, to: -1, script: ""})
	case []any:
		elems := stringList(c)
		if len(elems) == 0 {
			return out
		}

		return append(out, hookCmd{loc: loc, text: strings.Join(elems, " "), elems: elems, at: -1, to: -1, script: ""})
	default:
		return out
	}
}
