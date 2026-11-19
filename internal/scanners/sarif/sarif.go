// Package sarif reads the subset of SARIF 2.1.0 that Cerberus needs from a
// scanner's report. Unknown fields are allowed, because SARIF is extensible. A
// report that leaves out what the subset requires is an error: reading it as
// "no results" would make a broken scanner look clean (decision D6).
package sarif

import (
	"encoding/json"
	"errors"
)

const (
	version = "2.1.0"

	// MaxInput is the largest report Decode reads.
	MaxInput = 32 << 20

	// maxLine is far past any real file and keeps line arithmetic from
	// overflowing.
	maxLine = 1 << 30
)

// ErrMalformed means a report is not the SARIF this package reads. It is fixed
// text: a report quotes the files it scanned, so no error repeats one.
var ErrMalformed = errors.New("sarif: malformed report")

// Result is one finding of a report.
type Result struct {
	RuleID string
	Level  string
	// Properties holds the result's string-valued properties.
	Properties map[string]string
	// URI is the first location's artifact, exactly as the scanner wrote it.
	URI string
	// StartLine is the first location's line, counted from 1.
	StartLine int
	// Annotation is the first location's own message. It is scanner text: match it
	// against fixed strings, and never keep or print it.
	Annotation string
}

type report struct {
	Version string `json:"version"`
	Runs    *[]run `json:"runs"`
}

type run struct {
	Results *[]result `json:"results"`
}

type result struct {
	RuleID     string         `json:"ruleId"`
	Level      string         `json:"level"`
	Properties map[string]any `json:"properties"`
	Locations  []location     `json:"locations"`
}

type location struct {
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	PhysicalLocation *struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

// Decode reads every result of a report. Runs and their results must be present:
// SARIF uses an absent results array for a run that computed none.
func Decode(data []byte) ([]Result, error) {
	if len(data) > MaxInput {
		return nil, ErrMalformed
	}

	var raw report
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, ErrMalformed
	}

	if raw.Version != version || raw.Runs == nil || len(*raw.Runs) == 0 {
		return nil, ErrMalformed
	}

	out := []Result{}

	for _, r := range *raw.Runs {
		if r.Results == nil {
			return nil, ErrMalformed
		}

		for i := range *r.Results {
			res, err := convert(&(*r.Results)[i])
			if err != nil {
				return nil, err
			}

			out = append(out, res)
		}
	}

	return out, nil
}

func convert(r *result) (Result, error) {
	if r.RuleID == "" || len(r.Locations) == 0 || r.Locations[0].PhysicalLocation == nil {
		return Result{}, ErrMalformed
	}

	loc := r.Locations[0].PhysicalLocation
	line := loc.Region.StartLine

	if loc.ArtifactLocation.URI == "" || line < 1 || line > maxLine {
		return Result{}, ErrMalformed
	}

	return Result{
		RuleID:     r.RuleID,
		Level:      r.Level,
		Properties: stringsOf(r.Properties),
		URI:        loc.ArtifactLocation.URI,
		StartLine:  line,
		Annotation: r.Locations[0].Message.Text,
	}, nil
}

func stringsOf(props map[string]any) map[string]string {
	out := make(map[string]string, len(props))

	for k, v := range props {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}

	return out
}
