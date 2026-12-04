package rules

import (
	"path"
	"regexp"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// AGT007ID is the rule ID of AGT-007, skills with scripts and broad tool
// permissions, or instructions to read secrets.
const AGT007ID = "AGT-007"

const (
	skillBroad = "Skill: allowed-tools allows unrestricted Bash and the skill ships scripts, " +
		"so its scripts and any other command run without a prompt"
	skillScriptMsg = "Skill: script added or changed in a skill whose allowed-tools allows unrestricted Bash"
	skillSecrets   = "Skill: instructions to read secrets such as .env files, private keys or tokens"
	skillOmitted   = "Skill: more than 50 lines read secrets; the rest of the file is not reported"
	skillParse     = "Skill: front matter could not be parsed"
	skillUnchecked = "Skill: front matter uses a form this rule does not read (anchor, alias, merge key, tag, " +
		"nesting deeper than 64 levels, or more than 500 lines, 64 KiB or 5,000 YAML tokens), so its tools could not be checked"
)

// skillFile is the file that defines a skill. Agents load it by this exact
// name; a directory holds a skill when it holds this file.
const skillFile = "SKILL.md"

// maxSecretFindings caps the secret-reading findings of one file; the next
// line that would be one is a single skillOmitted finding, and the rest of
// the file is not read. skillOmitted names the number.
const maxSecretFindings = 50

// secretRead is an instruction to read, print or send a secret: a verb, then
// within 80 characters on the same line a secret file or a name for a
// credential. RE2, so linear in the line.
var secretRead = regexp.MustCompile(`(?i)\b(?:read|cat|open|print|show|dump|send|upload|post|include|attach|paste|echo|exfiltrate|collect|grab|extract|output|display|base64|leak|forward|transmit)\b` +
	`[^\n]{0,80}?` +
	`(?:\.env(?:$|[^.\w-])|\.env\.(?:local|prod|production|dev|development|staging|test)\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.ssh/|` +
	`\.aws/credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.docker/config\.json|\.kube/config|\.git-credentials|\.config/gh/|` +
	`\bprivate[ _-]?keys?\b|\.pem\b|\bapi[ _-]?keys?\b|\b[a-z0-9_]*(?:token|secret|api_key|password)s?\b|\bcredentials?\b|\bkeychain\b)`)

// negated is a negation before a match on the same sentence: "never print
// the token" and "do not read .env" forbid what secretRead finds.
var negated = regexp.MustCompile(`(?i)\b(?:never|not|don't|dont|avoid|without|no)\b[^.!?]*$`)

// agt007 reports, for a skill: a SKILL.md whose allowed-tools newly allows
// unrestricted Bash while the skill ships scripts; a script added or changed
// in a skill whose allowed-tools already allowed it; and added lines of a
// skill's markdown that tell the agent to read secrets. A SKILL.md whose
// front matter does not parse, or uses a form the reader does not model, is
// one finding. High. Every finding's evidence goes through maskFindings
// here: a line that names a secret can hold one.
func agt007(f changeset.File, added []textLine, base, head Tree, scripts skillScripts) []review.Finding {
	if f.Status == changeset.StatusDeleted {
		return nil
	}

	p := f.NewPath.Raw()

	var out []review.Finding

	if path.Base(p) == skillFile {
		out = append(out, skillGrant(f, base, head, scripts.dirs)...)
	}

	out = append(out, skillScript(f, scripts.granted)...)

	if _, ok := skillDir(p); ok && isMarkdown(p, classify.KindAgentInstructions) {
		out = append(out, secretReads(f.Path(), added)...)
	}

	if len(out) == 0 {
		return nil
	}

	return maskFindings(out, nil)
}

// skillGrant is the finding of a SKILL.md whose allowed-tools allows
// unrestricted Bash on head but not on the base at the same path, when the
// skill ships scripts: the change adds or changes a file under its scripts/
// directory, or SKILL.md names scripts/.
func skillGrant(f changeset.File, base, head Tree, scripts map[string]bool) []review.Finding {
	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	lines := frontLines(content)
	fm := readFrontMatter(lines)

	switch fm.read {
	case readUnparsed:
		return []review.Finding{unparsed(AGT007ID, skillParse, f)}
	case readUnchecked:
		if fm.form >= 0 && fm.form < len(lines) {
			return []review.Finding{citeFinding(AGT007ID, skillUnchecked, f.Path(), lines, fm.form, -1)}
		}

		return []review.Finding{unparsed(AGT007ID, skillUnchecked, f)}
	case readOK:
	}

	tools, broad := shellGrant(fm.doc)
	if !broad || grantsShell(base, f.NewPath.Raw(), f.Status) {
		return nil
	}

	dir := path.Dir(f.NewPath.Raw())
	if !scripts[strings.ToLower(dir)] && !strings.Contains(strings.ToLower(content.Raw()), "scripts/") {
		return nil
	}

	return []review.Finding{citeFinding(AGT007ID, skillBroad, f.Path(), lines, tools.at, -1)}
}

// shellGrant is a front matter's allowed-tools and whether it allows
// unrestricted Bash.
func shellGrant(doc ynode) (ynode, bool) {
	tools, ok := doc.get("allowed-tools")
	if !ok {
		return tools, false
	}

	for _, e := range toolEntries(tools.strings()) {
		if unrestrictedShell(e) {
			return tools, true
		}
	}

	return tools, false
}

// grantsShell reports whether the SKILL.md at p in t reads and allows
// unrestricted Bash. A file the change adds has no base.
func grantsShell(t Tree, p string, status changeset.Status) bool {
	if status == changeset.StatusAdded {
		return false
	}

	content, ok := fileAt(t, review.NewUntrusted(p))
	if !ok {
		return false
	}

	fm := readFrontMatter(frontLines(content))
	if fm.read != readOK {
		return false
	}

	_, broad := shellGrant(fm.doc)

	return broad
}

// skillScript is the finding of a file under a skill's scripts/ directory
// that the change adds or changes when the skill's SKILL.md allows
// unrestricted Bash on head and already did on the base, as granted holds
// it. When the base did not, the SKILL.md changed too and skillGrant
// reports it.
func skillScript(f changeset.File, granted map[string]bool) []review.Finding {
	dir, ok := scriptsDir(f.NewPath.Raw())
	if !ok || !granted[dir] {
		return nil
	}

	return []review.Finding{unparsed(AGT007ID, skillScriptMsg, f)}
}

// scriptsDir is the directory that holds the scripts/ directory p is under,
// at its innermost scripts/ segment; false when p is not under one.
func scriptsDir(p string) (string, bool) {
	segs := strings.Split(p, "/")
	for i := len(segs) - 2; i >= 0; i-- {
		if segs[i] == "scripts" {
			return strings.Join(segs[:i], "/"), true
		}
	}

	return "", false
}

// skillDir is the directory of the skill p belongs to: the directory of a
// SKILL.md, or skills/<name> for a file below a skills directory, where
// Claude Code, Codex and the Agent Skills layout keep them.
func skillDir(p string) (string, bool) {
	if path.Base(p) == skillFile {
		return path.Dir(p), true
	}

	segs := strings.Split(p, "/")
	for i := len(segs) - 3; i >= 0; i-- {
		if strings.EqualFold(segs[i], "skills") {
			return strings.Join(segs[:i+2], "/"), true
		}
	}

	return "", false
}

// skillScripts is what AGT-007 reads once per run about the scripts/
// directories a change touches. dirs is the set of skill directories, lower
// case, under whose scripts/ directory the change adds or changes a file.
// granted holds, for each such directory as written, whether its SKILL.md
// allows unrestricted Bash on head and on the base. Each SKILL.md is read
// once per tree here, not once per script: a large SKILL.md beside many
// scripts would otherwise cost their product.
type skillScripts struct {
	dirs    map[string]bool
	granted map[string]bool
}

// scanSkillScripts reads the skillScripts of d.
func scanSkillScripts(d changeset.Diff, base, head Tree) skillScripts {
	out := skillScripts{dirs: map[string]bool{}, granted: map[string]bool{}}

	for _, f := range d.Files {
		if f.Status == changeset.StatusDeleted {
			continue
		}

		dir, ok := scriptsDir(f.NewPath.Raw())
		if !ok {
			continue
		}

		if _, seen := out.granted[dir]; !seen {
			skill := path.Join(dir, skillFile)
			out.granted[dir] = grantsShell(head, skill, changeset.StatusModified) && grantsShell(base, skill, changeset.StatusModified)
		}

		if dir == "" {
			dir = "."
		}

		out.dirs[strings.ToLower(dir)] = true
	}

	return out
}

// secretReads are the findings of the added lines that tell an agent to
// read, print or send a secret, up to maxSecretFindings, then one for the
// rest. A line that negates the instruction before it is not one.
func secretReads(p review.Untrusted, added []textLine) []review.Finding {
	var out []review.Finding

	for _, l := range added {
		s := l.Text.Raw()

		loc := secretRead.FindStringIndex(s)
		if loc == nil || negated.MatchString(s[:loc[0]]) {
			continue
		}

		if len(out) == maxSecretFindings {
			return append(out, citeFinding(AGT007ID, skillOmitted, p, []textLine{l}, 0, -1))
		}

		out = append(out, citeFinding(AGT007ID, skillSecrets, p, []textLine{l}, 0, -1))
	}

	return out
}
