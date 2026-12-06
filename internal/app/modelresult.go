package app

import (
	"context"
	"slices"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/verify"
)

// What became of a model review, as ModelResult.Status names it.
const (
	// ModelOK is a model.json Verify read; its kept findings count.
	ModelOK = "ok"
	// ModelUnavailable is a model.json that says the model did not answer.
	ModelUnavailable = "unavailable"
	// ModelRejected is a pack.json or model.json that failed its checks.
	ModelRejected = "rejected"
)

// ModelResult is what Report decides for a trace with a model review, with
// the counts behind it, as CerberusBench reads them (ADR 0014). Every value
// is Cerberus's own: the IDs are verify.RuleID of a fixed category.
type ModelResult struct {
	// Deterministic is the verdict of the rules and scanners alone; Outcome
	// adds the model findings Verify kept, as Report does.
	Deterministic, Outcome decide.Outcome
	Status                 string
	// ErrorClass is the class of an unavailable model review.
	ErrorClass string
	// Total counts the model's findings, the injection signal as one; Kept
	// are the rule IDs of those Verify kept, Dropped how many it dropped
	// (cite-or-drop), and Invalid how many Reason dropped as malformed.
	Total   int
	Kept    []string
	Dropped int
	Invalid int
	// Usage is the token count the API reported for the call.
	Usage verify.Usage
}

// ModelReview verifies the trace and adds the model review of pack.json and
// model.json the way Report does, without writing anything. A model input
// that fails its checks is ModelRejected and leaves the verdict to the rules
// (D6); an error means the trace itself did not verify.
func ModelReview(ctx context.Context, trace, packFile, modelFile string) (ModelResult, error) {
	v, err := verifyTrace(ctx, trace)
	if err != nil {
		return ModelResult{}, err
	}

	model, err := reviewModel(ReportOptions{Pack: packFile, Model: modelFile}, v)
	if err != nil {
		return ModelResult{}, err
	}

	kept := []string{}

	for _, f := range model.findings {
		if !slices.Contains(kept, f.RuleID) {
			kept = append(kept, f.RuleID)
		}
	}

	return ModelResult{
		Deterministic: v.outcome, Outcome: withModel(v, model).outcome, Status: model.status, ErrorClass: model.class,
		Total: model.total, Kept: kept, Dropped: model.dropped, Invalid: model.invalid, Usage: model.usage,
	}, nil
}
