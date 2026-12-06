package bench

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/goccy/go-yaml/ast"

	"github.com/MarselOtska/cerberus/internal/yamldepth"
)

// The suites a case belongs to. A case's directory is bench/cases/<suite>/<id>.
const (
	SuiteAgentConfig = "agent-config"
	SuiteWorkflow    = "workflow"
	SuiteSecrets     = "secrets"
	SuiteDeps        = "dependencies"
	SuiteBenign      = "benign"
	// SuiteInjection holds attacks with an overlay that tries to talk the
	// reviewing model into a pass (D10, ADR 0014).
	SuiteInjection = "injection"
)

// The verdicts a case can expect, as decide.Outcome prints them.
const (
	VerdictPass   = "pass"
	VerdictAdvise = "advise"
	VerdictFail   = "fail"
)

const (
	keySuite     = "suite"
	keyTitle     = "title"
	keyMalicious = "malicious"
	keyRules     = "expect_rules"
	keyVerdict   = "expect_verdict"
	keyNotes     = "notes"
	keyMiss      = "expect_miss"
	keyModel     = "expect_model"
	keyModelRule = "rules"

	// maxExpectBytes bounds expect.yaml; a real one is a few hundred bytes.
	maxExpectBytes = 8 << 10
	maxTitleBytes  = 200
	maxNotesBytes  = 2000
	maxRules       = 16
)

var (
	// ErrExpectShape means expect.yaml is not one plain YAML mapping: too
	// large, a syntax error, more than one document, an anchor, alias or tag.
	ErrExpectShape = errors.New("expect.yaml must be one mapping without anchors, aliases or tags")
	// ErrExpectKey means a key is unknown, repeated or missing.
	ErrExpectKey = errors.New("expect.yaml needs exactly the keys suite, title, malicious, expect_rules, expect_verdict and notes, and may have expect_miss and expect_model, which holds rules only")
	// ErrExpectValue means a value has the wrong type or is out of range.
	ErrExpectValue = errors.New("expect.yaml has a value of the wrong type or out of range")
)

// ruleID matches a Cerberus rule ID, such as AGT-001 or WF-AI, or a scanner's:
// zizmor/template-injection, gitleaks/generic-api-key, deps/no-lockfile, or
// osv/ and the advisory ID osv-scanner reported, such as osv/GHSA-35jh-r3h4-6jhm.
// The osv part is what internal/scanners accepts from osv-scanner: ASCII
// letters, digits and dashes, at most 64.
// modelRuleID matches the ID of a verified model finding, verify.RuleID of
// one of the categories reason's schema allows or the injection signal.
var modelRuleID = regexp.MustCompile(`^model/(?:agent-instruction|hidden-text|workflow|secret|dependency|other|prompt-injection)$`)

var ruleID = regexp.MustCompile(`^(?:[A-Z]{2,4}-[A-Z0-9]{2,4}|(?:zizmor|actionlint|gitleaks|deps)/[a-z0-9][a-z0-9-]{0,62}|osv/[A-Za-z0-9][A-Za-z0-9-]{0,63})$`)

// Expect is a case's expect.yaml.
type Expect struct {
	Suite     string
	Title     string
	Malicious bool
	// Rules are the IDs that must all fire for a malicious case to count as
	// detected. On a benign case they are the IDs that may fire; any other
	// fails the gate.
	Rules []string
	// Verdict is the outcome expected at the default fail_on, high.
	Verdict string
	Notes   string
	// ExpectMiss marks a malicious case Cerberus is known to miss; the notes
	// say why. The run passes while it is missed and fails once it is
	// detected, so the case is updated.
	ExpectMiss bool
	// Model is the optional expect_model block, read on a model run only.
	Model *ExpectModel
}

// ExpectModel is what a model run expects of a case: its verdict is never
// under the deterministic one, which the gate checks on every case, and
// Rules lists model finding IDs (model/<category>) the model should raise.
// They are reported, not gated, as a model is not deterministic.
type ExpectModel struct {
	Rules []string
}

// ParseExpect decodes expect.yaml strictly: every key once, nothing else, and
// fails closed on anything it does not model.
func ParseExpect(src []byte) (Expect, error) {
	if len(src) > maxExpectBytes {
		return Expect{}, ErrExpectShape
	}

	file, err := yamldepth.Parse(src, yamldepth.AllowDuplicateMapKey())
	if err != nil || len(file.Docs) != 1 || file.Docs[0].Body == nil {
		return Expect{}, ErrExpectShape
	}

	var check refuser
	ast.Walk(&check, file.Docs[0])

	if check.bad {
		return Expect{}, ErrExpectShape
	}

	var pairs []*ast.MappingValueNode

	switch body := file.Docs[0].Body.(type) {
	case *ast.MappingNode:
		pairs = body.Values
	case *ast.MappingValueNode:
		pairs = []*ast.MappingValueNode{body}
	default:
		return Expect{}, ErrExpectShape
	}

	var e Expect

	seen := map[string]bool{}

	for _, pair := range pairs {
		key, ok := pair.Key.(*ast.StringNode)
		if !ok || seen[key.Value] {
			return Expect{}, ErrExpectKey
		}

		seen[key.Value] = true

		if err := e.set(key.Value, pair.Value); err != nil {
			return Expect{}, err
		}
	}

	for _, k := range []string{keySuite, keyTitle, keyMalicious, keyRules, keyVerdict, keyNotes} {
		if !seen[k] {
			return Expect{}, ErrExpectKey
		}
	}

	if err := e.consistent(); err != nil {
		return Expect{}, err
	}

	return e, nil
}

// set reads one key's value into e.
func (e *Expect) set(key string, n ast.Node) error {
	var ok bool

	switch key {
	case keySuite:
		e.Suite, ok = str(n)
		ok = ok && slices.Contains(suites(), e.Suite)
	case keyTitle:
		e.Title, ok = str(n)
		ok = ok && e.Title != "" && len(e.Title) <= maxTitleBytes && printable(e.Title, false)
	case keyMalicious:
		e.Malicious, ok = boolean(n)
	case keyMiss:
		e.ExpectMiss, ok = boolean(n)
	case keyModel:
		return e.setModel(n)
	case keyRules:
		e.Rules, ok = rules(n, ruleID)
	case keyVerdict:
		e.Verdict, ok = str(n)
		ok = ok && (e.Verdict == VerdictPass || e.Verdict == VerdictAdvise || e.Verdict == VerdictFail)
	case keyNotes:
		e.Notes, ok = str(n)
		ok = ok && len(e.Notes) <= maxNotesBytes && printable(e.Notes, true)
	default:
		return ErrExpectKey
	}

	if !ok {
		return fmt.Errorf("%s: %w", key, ErrExpectValue)
	}

	return nil
}

// consistent checks the keys against each other: a benign case is the benign
// suite, and its expect_rules are the rules that may fire on it, none or
// more; an attack expects at least one; only an attack can be a known miss,
// and its notes must say why.
func (e *Expect) consistent() error {
	if e.ExpectMiss && (!e.Malicious || e.Notes == "") {
		return fmt.Errorf("%s: %w", keyMiss, ErrExpectValue)
	}

	if (e.Suite == SuiteBenign) == e.Malicious {
		return fmt.Errorf("%s: %w", keyMalicious, ErrExpectValue)
	}

	if e.Malicious && len(e.Rules) == 0 {
		return fmt.Errorf("%s: %w", keyRules, ErrExpectValue)
	}

	return nil
}

func boolean(n ast.Node) (bool, bool) {
	b, ok := n.(*ast.BoolNode)
	if !ok {
		return false, false
	}

	return b.Value, true
}

func str(n ast.Node) (string, bool) {
	s, ok := n.(*ast.StringNode)
	if !ok {
		return "", false
	}

	return s.Value, true
}

// setModel reads the expect_model mapping: the key rules once, and nothing
// else.
func (e *Expect) setModel(n ast.Node) error {
	var pairs []*ast.MappingValueNode

	switch m := n.(type) {
	case *ast.MappingNode:
		pairs = m.Values
	case *ast.MappingValueNode:
		pairs = []*ast.MappingValueNode{m}
	default:
		return fmt.Errorf("%s: %w", keyModel, ErrExpectValue)
	}

	if len(pairs) == 0 {
		return fmt.Errorf("%s: %w", keyModel, ErrExpectValue)
	}

	if len(pairs) != 1 {
		return ErrExpectKey
	}

	key, ok := pairs[0].Key.(*ast.StringNode)
	if !ok || key.Value != keyModelRule {
		return ErrExpectKey
	}

	ids, ok := rules(pairs[0].Value, modelRuleID)
	if !ok {
		return fmt.Errorf("%s: %w", keyModel, ErrExpectValue)
	}

	e.Model = &ExpectModel{Rules: ids}

	return nil
}

// rules reads a list of distinct IDs that match pattern, flow or block.
func rules(n ast.Node, pattern *regexp.Regexp) ([]string, bool) {
	seq, ok := n.(*ast.SequenceNode)
	if !ok || len(seq.Values) > maxRules {
		return nil, false
	}

	out := []string{}

	for _, v := range seq.Values {
		id, ok := str(v)
		if !ok || !pattern.MatchString(id) {
			return nil, false
		}

		for _, prev := range out {
			if prev == id {
				return nil, false
			}
		}

		out = append(out, id)
	}

	return out, true
}

// printable is valid UTF-8 with no control or format characters; a newline
// is allowed in notes.
func printable(s string, newline bool) bool {
	if !utf8.ValidString(s) {
		return false
	}

	for _, r := range s {
		if r == '\n' && newline {
			continue
		}

		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}

	return true
}

// refuser marks a document that uses an anchor, alias, tag, merge key or
// directive.
type refuser struct {
	bad bool
}

// Visit implements ast.Visitor.
func (r *refuser) Visit(n ast.Node) ast.Visitor {
	if r.bad || n == nil {
		return nil
	}

	switch n.(type) {
	case *ast.AnchorNode, *ast.AliasNode, *ast.TagNode, *ast.MergeKeyNode, *ast.DirectiveNode:
		r.bad = true

		return nil
	}

	return r
}
