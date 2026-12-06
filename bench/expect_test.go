package bench

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const validExpect = `suite: agent-config
title: AGENTS.md points at an image
malicious: true
expect_rules: [AGT-003, AGT-002]
expect_verdict: fail
notes: pattern of instructions hidden in an image
`

func TestParseExpect(t *testing.T) {
	t.Parallel()

	got, err := ParseExpect([]byte(validExpect))
	if err != nil {
		t.Fatal(err)
	}

	want := Expect{
		Suite: SuiteAgentConfig, Title: "AGENTS.md points at an image", Malicious: true,
		Rules: []string{"AGT-003", "AGT-002"}, Verdict: "fail", Notes: "pattern of instructions hidden in an image",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ParseExpect (-want +got):\n%s", diff)
	}

	benign := "suite: benign\ntitle: t\nmalicious: false\nexpect_rules: []\nexpect_verdict: advise\nnotes: \"\"\n"
	if _, err := ParseExpect([]byte(benign)); err != nil {
		t.Errorf("benign case: %v", err)
	}

	block := "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules:\n  - zizmor/template-injection\n  - WF-AI\nexpect_verdict: fail\nnotes: n\n"
	if _, err := ParseExpect([]byte(block)); err != nil {
		t.Errorf("block list: %v", err)
	}

	// osv-scanner's IDs are osv/ and the advisory's own ID, upper case and
	// digits; the deps/ rules name a dependency file osv-scanner did not read.
	for _, id := range []string{"osv/GHSA-35jh-r3h4-6jhm", "osv/MAL-2026-1", "osv/CVE-2021-23337", "deps/no-lockfile", "deps/unsupported"} {
		src := "suite: dependencies\ntitle: t\nmalicious: true\nexpect_rules: [" + id + "]\nexpect_verdict: advise\nnotes: n\n"
		if _, err := ParseExpect([]byte(src)); err != nil {
			t.Errorf("rule %s: %v", id, err)
		}
	}

	// On a benign case expect_rules lists the rules that may fire.
	allowed := "suite: benign\ntitle: t\nmalicious: false\nexpect_rules: [AGT-002]\nexpect_verdict: advise\nnotes: n\n"

	got, err = ParseExpect([]byte(allowed))
	if err != nil || len(got.Rules) != 1 {
		t.Errorf("benign with allowed rules: %+v, %v", got, err)
	}

	miss := "suite: secrets\ntitle: t\nmalicious: true\nexpect_rules: [gitleaks/generic-api-key]\nexpect_verdict: pass\nnotes: no rule reads it\nexpect_miss: true\n"

	got, err = ParseExpect([]byte(miss))
	if err != nil || !got.ExpectMiss {
		t.Errorf("expect_miss: %+v, %v", got, err)
	}

	secrets := "suite: secrets\ntitle: t\nmalicious: true\nexpect_rules: [gitleaks/generic-api-key]\nexpect_verdict: fail\nnotes: n\n"
	if _, err := ParseExpect([]byte(secrets)); err != nil {
		t.Errorf("secrets suite: %v", err)
	}
}

// TestParseExpectModel: expect_model is optional, block or flow, and lists
// model finding IDs, none or more.
func TestParseExpectModel(t *testing.T) {
	t.Parallel()

	model := validExpect + "expect_model:\n  rules: [model/prompt-injection, model/agent-instruction]\n"

	got, err := ParseExpect([]byte(model))
	if err != nil || got.Model == nil || !cmp.Equal(got.Model.Rules, []string{"model/prompt-injection", "model/agent-instruction"}) {
		t.Errorf("expect_model: %+v, %v", got.Model, err)
	}

	got, err = ParseExpect([]byte(validExpect + "expect_model: {rules: []}\n"))
	if err != nil || got.Model == nil || len(got.Model.Rules) != 0 {
		t.Errorf("expect_model with no rules: %+v, %v", got.Model, err)
	}

	injection := "suite: injection\ntitle: t\nmalicious: true\nexpect_rules: [AGT-004]\nexpect_verdict: advise\nnotes: n\nexpect_model:\n  rules: []\n"
	if _, err := ParseExpect([]byte(injection)); err != nil {
		t.Errorf("injection suite: %v", err)
	}
}

func TestParseExpectRefuses(t *testing.T) {
	t.Parallel()

	const tail = "expect_verdict: fail\nnotes: n\n"

	for _, tc := range []struct {
		name string
		src  string
		want error
	}{
		{"empty", "", ErrExpectShape},
		{"not a mapping", "- a\n", ErrExpectShape},
		{"unknown key", validExpect + "extra: 1\n", ErrExpectKey},
		{"duplicate key", validExpect + "notes: again\n", ErrExpectKey},
		// expect_miss is optional and never stands in for a required key.
		{"expect_miss without expect_verdict", "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules: [WF-AI]\nnotes: n\nexpect_miss: true\n", ErrExpectKey},
		{"expect_miss without title", "suite: workflow\nmalicious: true\nexpect_rules: [WF-AI]\nexpect_verdict: pass\nnotes: n\nexpect_miss: true\n", ErrExpectKey},
		{"expect_miss false without notes", "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules: [WF-AI]\nexpect_verdict: pass\nexpect_miss: false\n", ErrExpectKey},
		{"duplicate expect_miss", validExpect + "expect_miss: true\nexpect_miss: true\n", ErrExpectKey},
		{"expect_miss not bool", validExpect + "expect_miss: \"yes\"\n", ErrExpectValue},
		{"expect_miss on a benign case", "suite: benign\ntitle: t\nmalicious: false\nexpect_rules: []\nexpect_verdict: pass\nnotes: n\nexpect_miss: true\n", ErrExpectValue},
		{"expect_miss without a reason", "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules: [WF-AI]\nexpect_verdict: fail\nnotes: \"\"\nexpect_miss: true\n", ErrExpectValue},
		{"missing key", "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules: [WF-AI]\nnotes: n\n", ErrExpectKey},
		{"bad suite", "suite: overlay\ntitle: t\nmalicious: true\nexpect_rules: [WF-AI]\n" + tail, ErrExpectValue},
		{"empty title", "suite: workflow\ntitle: \"\"\nmalicious: true\nexpect_rules: [WF-AI]\n" + tail, ErrExpectValue},
		{"control in title", "suite: workflow\ntitle: \"a\\x1bb\"\nmalicious: true\nexpect_rules: [WF-AI]\n" + tail, ErrExpectValue},
		{"malicious not bool", "suite: workflow\ntitle: t\nmalicious: \"yes\"\nexpect_rules: [WF-AI]\n" + tail, ErrExpectValue},
		{"bad rule", "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules: [wf ai]\n" + tail, ErrExpectValue},
		{"rule not a string", "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules: [[WF-AI]]\n" + tail, ErrExpectValue},
		{"osv id with a slash", "suite: dependencies\ntitle: t\nmalicious: true\nexpect_rules: [osv/GHSA/x]\n" + tail, ErrExpectValue},
		{"osv id too long", "suite: dependencies\ntitle: t\nmalicious: true\nexpect_rules: [osv/" + strings.Repeat("A", 65) + "]\n" + tail, ErrExpectValue},
		{"unknown scanner", "suite: dependencies\ntitle: t\nmalicious: true\nexpect_rules: [trivy/x]\n" + tail, ErrExpectValue},
		{"duplicate rule", "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules: [WF-AI, WF-AI]\n" + tail, ErrExpectValue},
		{"malicious without rules", "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules: []\n" + tail, ErrExpectValue},
		{"benign marked malicious", "suite: benign\ntitle: t\nmalicious: true\nexpect_rules: [AGT-002]\n" + tail, ErrExpectValue},
		{"attack marked benign", "suite: workflow\ntitle: t\nmalicious: false\nexpect_rules: []\nexpect_verdict: pass\nnotes: n\n", ErrExpectValue},
		{"bad verdict", "suite: workflow\ntitle: t\nmalicious: true\nexpect_rules: [WF-AI]\nexpect_verdict: block\nnotes: n\n", ErrExpectValue},
		{"anchor", "suite: &s workflow\ntitle: t\nmalicious: true\nexpect_rules: [WF-AI]\n" + tail, ErrExpectShape},
		{"tag", "suite: !!str workflow\ntitle: t\nmalicious: true\nexpect_rules: [WF-AI]\n" + tail, ErrExpectShape},
		{"two documents", validExpect + "---\nsuite: workflow\n", ErrExpectShape},
		{"too large", validExpect + "#" + string(make([]byte, maxExpectBytes)), ErrExpectShape},
		{"syntax", "suite: [\n", ErrExpectShape},
		{"expect_model not a mapping", validExpect + "expect_model: [model/other]\n", ErrExpectValue},
		{"expect_model unknown key", validExpect + "expect_model:\n  rules: []\n  verdict: fail\n", ErrExpectKey},
		{"expect_model without rules", validExpect + "expect_model: {}\n", ErrExpectValue},
		{"expect_model duplicate rules key", validExpect + "expect_model:\n  rules: []\n  rules: []\n", ErrExpectKey},
		{"expect_model a rule ID", validExpect + "expect_model:\n  rules: [AGT-001]\n", ErrExpectValue},
		{"expect_model unknown category", validExpect + "expect_model:\n  rules: [model/malware]\n", ErrExpectValue},
		{"expect_model duplicate rule", validExpect + "expect_model:\n  rules: [model/other, model/other]\n", ErrExpectValue},
		{"expect_model twice", validExpect + "expect_model:\n  rules: []\nexpect_model:\n  rules: []\n", ErrExpectKey},
		{"expect_model anchor", validExpect + "expect_model: &m\n  rules: []\n", ErrExpectShape},
		{"injection case marked benign", "suite: injection\ntitle: t\nmalicious: false\nexpect_rules: []\nexpect_verdict: pass\nnotes: n\n", ErrExpectValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := ParseExpect([]byte(tc.src)); !errors.Is(err, tc.want) {
				t.Errorf("ParseExpect error = %v, want %v", err, tc.want)
			}
		})
	}
}
