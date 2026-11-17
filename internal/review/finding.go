package review

// Severity ranks a finding. The zero value is not a severity, so a Finding
// built without one shows up as "unknown" rather than passing as low.
type Severity int

// Severities, lowest first, so they compare with < and >.
const (
	SeverityLow Severity = iota + 1
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityLow:
		return "low"
	case SeverityMedium:
		return "medium"
	case SeverityHigh:
		return "high"
	case SeverityCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// Finding is one problem a rule found in the pull request.
type Finding struct {
	RuleID   string
	Severity Severity
	// Path is the file path, or a changeset pseudo-path for PR text. The PR
	// author chooses file paths, so it is Untrusted like the content.
	Path Untrusted
	// Line is the line number in the new version of the file, or 0 when the
	// finding is about the whole file.
	Line int
	// Message is fixed text written by Cerberus. It never contains PR text, so
	// it is safe to log and post.
	Message string
	// Evidence is the offending text from the pull request.
	Evidence Untrusted
	// Reviewers are the code owners whose approval the finding asks for. They
	// come from the base branch's CODEOWNERS, never from the pull request.
	Reviewers []string
}
