package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/token"

	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/suppress"
	"github.com/MarselOtska/cerberus/internal/yamldepth"
)

// MaxBytes caps the file before it is parsed. v1 needs a few dozen bytes; the
// cap bounds the parser's work but does not make it trivial: 64 KiB of
// unclosed "[" took 1.0 to 1.3 s to reject on a darwin/arm64 laptop
// (go1.27.4, no -race), against 10 to 350 ms for other inputs at the cap.
const MaxBytes = 64 << 10

// The keys of schema v1.
const (
	keyVersion = "version"
	keyFailOn  = "fail_on"
	keyReason  = "reason"
	keyModel   = "model"

	keyProvider = "provider"
	keyBaseURL  = "base_url"

	keySuppressions = "suppressions"
	keyRule         = "rule"
	keyPath         = "path"

	keyRules          = "rules"
	keyAGT005         = "AGT-005"
	keyAllowRemoteMCP = "allow_remote_mcp"
)

// MaxHosts bounds rules.AGT-005.allow_remote_mcp.
const MaxHosts = 100

// DefaultModel is the model Reason asks when the file names none.
const DefaultModel = "claude-opus-5-5"

// The providers reason.provider names (ADR 0010).
const (
	// ProviderAnthropic is the Claude Messages API, the default.
	ProviderAnthropic = "anthropic"
	// ProviderOpenAI is any server of the OpenAI Chat Completions API:
	// OpenAI, Gemini's compatible endpoint, Ollama, vLLM.
	ProviderOpenAI = "openai"
)

// MaxBaseURL bounds reason.base_url, as pack.MaxBaseURL does.
const MaxBaseURL = 256

// modelPattern and openAIModelPattern are pack.ValidModelFor's: a model name
// is sent to the API and written to model.json, so it is held to a small
// alphabet. A test keeps them equal; config does not import pack, which would
// bring the diff parser in.
var (
	modelPattern       = regexp.MustCompile(`^claude-[a-z0-9.-]{1,60}$`)            //nolint:gochecknoglobals // compiled once, never written.
	openAIModelPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`) //nolint:gochecknoglobals // compiled once, never written.
)

// The errors Parse wraps. None of their messages, nor the line and key Parse
// adds, quote the file.
var (
	// ErrTooLarge means the file is over MaxBytes.
	ErrTooLarge = errors.New("config is larger than 64 KiB")
	// ErrSyntax means the file is not valid YAML.
	ErrSyntax = errors.New("invalid YAML")
	// ErrTooDeep means the file nests deeper than yamldepth.MaxDepth levels,
	// past which goccy's parser allocates memory quadratic in the depth.
	ErrTooDeep = errors.New("config nests too deep")
	// ErrTooManyTokens means the file has more than yamldepth.MaxTokens
	// YAML tokens, past which goccy's parser costs time quadratic in them.
	ErrTooManyTokens = errors.New("config has too many YAML tokens")
	// ErrDocuments means the file holds more than one YAML document.
	ErrDocuments = errors.New("config must be one YAML document")
	// ErrAnchor means the file uses an anchor or an alias. They are refused
	// so that no config can expand into a billion-laughs bomb (T8).
	ErrAnchor = errors.New("anchors and aliases are not allowed")
	// ErrTag means the file uses a YAML tag such as !!str.
	ErrTag = errors.New("tags are not allowed")
	// ErrNotMapping means the top level is not a mapping of keys to values.
	ErrNotMapping = errors.New("config must be a mapping")
	// ErrUnknownKey means a key is not in the schema. The key is not named:
	// it is the file's text.
	ErrUnknownKey = errors.New("unknown key")
	// ErrDuplicateKey means a key appears twice.
	ErrDuplicateKey = errors.New("duplicate key")
	// ErrMissingVersion means the file has no version key, which includes an
	// empty file and one that holds only comments.
	ErrMissingVersion = errors.New("version is required")
	// ErrVersion means version is not exactly 1.
	ErrVersion = errors.New("must be 1")
	// ErrFailOn means a fail_on or --fail-on value is not a known severity.
	ErrFailOn = errors.New("must be high, medium, low or none")
	// ErrModel means reason.model is not a model name for the provider: for
	// anthropic "claude-" then 1 to 60 of a-z, 0-9, "." and "-"; for openai
	// a letter or digit then up to 127 of letters, digits, ".", "_", ":", "/"
	// and "-".
	ErrModel = errors.New("must be a model name such as claude-opus-5-5, or with provider openai one such as llama3.1:8b")
	// ErrProvider means reason.provider is not anthropic or openai.
	ErrProvider = errors.New("must be anthropic or openai")
	// ErrBaseURL means reason.base_url is not a URL the model key may be sent
	// to; see ValidBaseURL.
	ErrBaseURL = errors.New("must be an https URL, or http to localhost, 127.0.0.1 or [::1], with no user, query or fragment, at most 256 bytes")
	// ErrEndpoint means the reason keys do not fit together: provider openai
	// needs base_url and model, and base_url is for provider openai only.
	ErrEndpoint = errors.New("provider openai needs base_url and model, and base_url is for provider openai only")
	// ErrSuppressions means suppressions is not a list of mappings, or holds
	// more than suppress.MaxEntries of them.
	ErrSuppressions = errors.New("must be a list of at most 100 mappings")
	// ErrSuppression means an entry lacks rule, path or reason, or one of
	// them is not a plain string. A bad value wraps suppress.ErrRule,
	// suppress.ErrPath or suppress.ErrReason instead.
	ErrSuppression = errors.New("needs rule, path and reason, each a string")
	// ErrAllowRemoteMCP means rules.AGT-005.allow_remote_mcp is not a list,
	// or holds more than MaxHosts entries.
	ErrAllowRemoteMCP = errors.New("must be a list of at most 100 host names")
	// ErrHost means an entry of allow_remote_mcp is not a host name ValidHost
	// accepts, or is listed twice.
	ErrHost = errors.New("must be a lowercase host name without scheme, port, wildcard or trailing dot, listed once")
)

// Config is the parsed .cerberus.yaml.
type Config struct {
	// FailOn is the lowest severity that fails the scan; zero never fails.
	// It is SeverityHigh when the file does not set fail_on.
	FailOn review.Severity
	// Model is the model Reason asks, from reason.model. It is DefaultModel
	// when the file does not set it, which only provider anthropic allows.
	Model string
	// Provider is reason.provider: ProviderAnthropic, the default, or
	// ProviderOpenAI.
	Provider string
	// BaseURL is reason.base_url, the API root of an OpenAI-compatible
	// server; set with ProviderOpenAI only, and then always.
	BaseURL string
	// Suppressions are the entries of suppressions, in file order, each
	// reason trimmed. They come from the base branch only (ADR 0004, 0009).
	Suppressions []suppress.Entry
	// AllowRemoteMCP is rules.AGT-005.allow_remote_mcp: the hosts a remote
	// MCP server may be on without an AGT-005 finding, matched exactly. It
	// comes from the base branch only (ADR 0004, 0011).
	AllowRemoteMCP []string
}

// Default is the config of a repository without .cerberus.yaml.
func Default() Config {
	return Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic, BaseURL: "", Suppressions: nil, AllowRemoteMCP: nil}
}

// ParseFailOn reads a severity threshold, as fail_on and --fail-on give it.
// "none" is advise mode and returns zero, which decide.Decide never fails on.
// Critical is not offered: a threshold above high would let high findings,
// such as a new MCP server or hidden Unicode, pass a gate that is meant to
// stop them. Matching is exact, so "HIGH" is an error.
func ParseFailOn(s string) (review.Severity, error) {
	switch s {
	case "high":
		return review.SeverityHigh, nil
	case "medium":
		return review.SeverityMedium, nil
	case "low":
		return review.SeverityLow, nil
	case "none":
		return 0, nil
	default:
		return 0, ErrFailOn
	}
}

// Parse reads a .cerberus.yaml. Keys absent from the file take their default.
// An error comes with Default, not the zero Config, whose FailOn means advise
// mode: a caller that drops the error then still fails on high.
func Parse(src review.Untrusted) (Config, error) {
	// The base branch's bytes go to the parser and nowhere else; no error
	// below quotes them.
	cfg, err := parse([]byte(src.Raw()))
	if err != nil {
		return Default(), err
	}

	return cfg, nil
}

func parse(data []byte) (Config, error) {
	if len(data) > MaxBytes {
		return Config{}, ErrTooLarge
	}

	// Duplicate keys are allowed through the parser so that Parse reports them
	// itself, with a line and without the parser's quote of the source.
	file, err := yamldepth.Parse(data, yamldepth.AllowDuplicateMapKey())

	var deep *yamldepth.TooDeepError
	if errors.As(err, &deep) {
		return Config{}, fmt.Errorf("line %d: %w", deep.Line, ErrTooDeep)
	}

	var many *yamldepth.TooManyTokensError
	if errors.As(err, &many) {
		return Config{}, fmt.Errorf("line %d: %w", many.Line, ErrTooManyTokens)
	}

	if err != nil {
		return Config{}, syntaxError(err)
	}

	// Every document is walked, so a %YAML directive, which the parser puts
	// in a document of its own, is reported as what it is.
	var check refuser
	for _, doc := range file.Docs {
		ast.Walk(&check, doc)
	}

	if check.err != nil {
		return Config{}, check.err
	}

	if len(file.Docs) > 1 {
		return Config{}, fmt.Errorf("line %d: %w", docLine(file.Docs[1]), ErrDocuments)
	}

	if len(file.Docs) == 0 || file.Docs[0].Body == nil {
		return Config{}, ErrMissingVersion
	}

	pairs, err := mapping(file.Docs[0].Body)
	if err != nil {
		return Config{}, err
	}

	return fields(pairs)
}

// fields reads the pairs of the top-level mapping into a Config.
func fields(pairs []*ast.MappingValueNode) (Config, error) {
	cfg := Default()
	seen := map[string]bool{}

	for _, pair := range pairs {
		key, ok := pair.Key.(*ast.StringNode)
		if !ok || !topKey(key.Value) {
			return Config{}, fmt.Errorf("line %d: %w", line(pair.Key), ErrUnknownKey)
		}

		// key.Value is one of the constants here, so naming it quotes
		// nothing the file chose.
		if seen[key.Value] {
			return Config{}, fmt.Errorf("line %d: %s: %w", line(pair.Key), key.Value, ErrDuplicateKey)
		}

		seen[key.Value] = true

		if err := field(&cfg, key.Value, pair.Value); err != nil {
			return Config{}, err
		}
	}

	if !seen[keyVersion] {
		return Config{}, ErrMissingVersion
	}

	return cfg, nil
}

// field reads the value of one top-level key into cfg.
func field(cfg *Config, key string, n ast.Node) error {
	var err error

	switch key {
	case keyVersion:
		err = version(n)
	case keyFailOn:
		cfg.FailOn, err = failOn(n)
	case keyReason:
		// The sections' errors carry their own line and key.
		cfg.Model, cfg.Provider, cfg.BaseURL, err = reasonSection(n)

		return err
	case keySuppressions:
		cfg.Suppressions, err = suppressions(n)

		return err
	case keyRules:
		cfg.AllowRemoteMCP, err = rulesSection(n)

		return err
	}

	if err != nil {
		return fmt.Errorf("line %d: %s %w", line(n), key, err)
	}

	return nil
}

// topKey reports whether k is a top-level key of schema v1.
func topKey(k string) bool {
	switch k {
	case keyVersion, keyFailOn, keyReason, keySuppressions, keyRules:
		return true
	default:
		return false
	}
}

// suppressions reads the suppressions list. An empty list is allowed; a
// missing value is not, so a half-written key fails rather than reads as none.
func suppressions(n ast.Node) ([]suppress.Entry, error) {
	seq, ok := n.(*ast.SequenceNode)
	if !ok || len(seq.Values) > suppress.MaxEntries {
		return nil, fmt.Errorf("line %d: %s %w", line(n), keySuppressions, ErrSuppressions)
	}

	entries := make([]suppress.Entry, 0, len(seq.Values))

	for i, item := range seq.Values {
		e, err := suppression(item, i)
		if err != nil {
			return nil, err
		}

		entries = append(entries, e)
	}

	return entries, nil
}

// suppression reads entry i of suppressions: exactly rule, path and reason.
// Errors name the entry by index and the key by its constant, never the
// file's text.
func suppression(n ast.Node, i int) (suppress.Entry, error) {
	var pairs []*ast.MappingValueNode

	switch m := n.(type) {
	case *ast.MappingNode:
		pairs = m.Values
	case *ast.MappingValueNode:
		pairs = []*ast.MappingValueNode{m}
	default:
		return suppress.Entry{}, fmt.Errorf("line %d: %s[%d] %w", line(n), keySuppressions, i, ErrSuppression)
	}

	values := map[string]string{}

	for _, pair := range pairs {
		key, ok := pair.Key.(*ast.StringNode)
		if !ok || (key.Value != keyRule && key.Value != keyPath && key.Value != keyReason) {
			return suppress.Entry{}, fmt.Errorf("line %d: %s[%d]: %w", line(pair.Key), keySuppressions, i, ErrUnknownKey)
		}

		if _, dup := values[key.Value]; dup {
			return suppress.Entry{}, fmt.Errorf("line %d: %s[%d].%s: %w", line(pair.Key), keySuppressions, i, key.Value, ErrDuplicateKey)
		}

		v, ok := pair.Value.(*ast.StringNode)
		if !ok {
			return suppress.Entry{}, fmt.Errorf("line %d: %s[%d].%s %w", line(pair.Value), keySuppressions, i, key.Value, ErrSuppression)
		}

		values[key.Value] = v.Value

		if err := validators[key.Value](v.Value); err != nil {
			return suppress.Entry{}, fmt.Errorf("line %d: %s[%d].%s: %w", line(pair.Value), keySuppressions, i, key.Value, err)
		}
	}

	if len(values) != 3 {
		return suppress.Entry{}, fmt.Errorf("line %d: %s[%d] %w", line(n), keySuppressions, i, ErrSuppression)
	}

	return suppress.Entry{Rule: values[keyRule], Path: values[keyPath], Reason: strings.TrimSpace(values[keyReason])}, nil
}

// validators check each value of a suppression with suppress's checks, the
// ones decodeTrace runs again on the trace.
//
//nolint:gochecknoglobals // a fixed table, never written.
var validators = map[string]func(string) error{
	keyRule:   suppress.ValidRule,
	keyPath:   suppress.ValidPath,
	keyReason: suppress.ValidReason,
}

// rulesSection reads the rules mapping. AGT-005 is the only rule with
// settings, and allow_remote_mcp its only key. It returns the allowlist, nil
// when the file does not set it.
func rulesSection(n ast.Node) ([]string, error) {
	pairs, err := sectionPairs(n, keyRules)
	if err != nil {
		return nil, err
	}

	var hosts []string

	for i, rule := range pairs {
		key, ok := rule.Key.(*ast.StringNode)
		if !ok || key.Value != keyAGT005 {
			return nil, fmt.Errorf("line %d: %s: %w", line(rule.Key), keyRules, ErrUnknownKey)
		}

		if i > 0 {
			return nil, fmt.Errorf("line %d: %s.%s: %w", line(rule.Key), keyRules, keyAGT005, ErrDuplicateKey)
		}

		if hosts, err = agt005Section(rule.Value); err != nil {
			return nil, err
		}
	}

	return hosts, nil
}

// agt005Section reads rules.AGT-005: allow_remote_mcp at most once.
func agt005Section(n ast.Node) ([]string, error) {
	const at = keyRules + "." + keyAGT005

	pairs, err := sectionPairs(n, at)
	if err != nil {
		return nil, err
	}

	var hosts []string

	for i, pair := range pairs {
		key, ok := pair.Key.(*ast.StringNode)
		if !ok || key.Value != keyAllowRemoteMCP {
			return nil, fmt.Errorf("line %d: %s: %w", line(pair.Key), at, ErrUnknownKey)
		}

		if i > 0 {
			return nil, fmt.Errorf("line %d: %s.%s: %w", line(pair.Key), at, keyAllowRemoteMCP, ErrDuplicateKey)
		}

		if hosts, err = allowRemoteMCP(pair.Value); err != nil {
			return nil, err
		}
	}

	return hosts, nil
}

// allowRemoteMCP reads the host list. An empty list is allowed; a missing
// value is not. Errors name the entry by index, never its text.
func allowRemoteMCP(n ast.Node) ([]string, error) {
	const at = keyRules + "." + keyAGT005 + "." + keyAllowRemoteMCP

	seq, ok := n.(*ast.SequenceNode)
	if !ok || len(seq.Values) > MaxHosts {
		return nil, fmt.Errorf("line %d: %s %w", line(n), at, ErrAllowRemoteMCP)
	}

	hosts := make([]string, 0, len(seq.Values))

	for i, item := range seq.Values {
		v, ok := item.(*ast.StringNode)
		if !ok || !ValidHost(v.Value) || slices.Contains(hosts, v.Value) {
			return nil, fmt.Errorf("line %d: %s[%d] %w", line(item), at, i, ErrHost)
		}

		hosts = append(hosts, v.Value)
	}

	return hosts, nil
}

// sectionPairs is the pairs of a mapping value, which the parser gives as a
// single pair when the mapping holds one key. at names the section in errors.
func sectionPairs(n ast.Node, at string) ([]*ast.MappingValueNode, error) {
	switch m := n.(type) {
	case *ast.MappingNode:
		return m.Values, nil
	case *ast.MappingValueNode:
		return []*ast.MappingValueNode{m}, nil
	default:
		return nil, fmt.Errorf("line %d: %s %w", line(n), at, ErrNotMapping)
	}
}

// ValidHost reports whether s is a host name allow_remote_mcp can hold:
// dot-separated labels of lowercase letters, digits and inner hyphens, each
// 1 to 63 characters, 253 in all. There is no scheme, port, wildcard or
// trailing dot, so a match against a URL's lowercased host is exact.
// decodeTrace runs it again on the trace.
func ValidHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}

	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, c := range []byte(label) {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}

	return true
}

// version accepts the plain integer 1 and nothing else: not "1", 0x1 or 1.0.
func version(n ast.Node) error {
	v, ok := n.(*ast.IntegerNode)
	if !ok || v.Token == nil || v.Token.Value != "1" {
		return ErrVersion
	}

	return nil
}

// failOn reads fail_on, which must be a string.
func failOn(n ast.Node) (review.Severity, error) {
	s, ok := n.(*ast.StringNode)
	if !ok {
		return 0, ErrFailOn
	}

	return ParseFailOn(s.Value)
}

// reasonSection reads the reason mapping: model, provider and base_url,
// each at most once and each a string. Which model names are allowed depends
// on the provider, which can come after the model, so the values are checked
// once all are read. It returns the model, the provider and the base URL.
func reasonSection(n ast.Node) (string, string, string, error) {
	var pairs []*ast.MappingValueNode

	switch m := n.(type) {
	case *ast.MappingNode:
		pairs = m.Values
	case *ast.MappingValueNode:
		pairs = []*ast.MappingValueNode{m}
	default:
		return "", "", "", fmt.Errorf("line %d: %s %w", line(n), keyReason, ErrNotMapping)
	}

	values := map[string]*ast.StringNode{}

	for _, pair := range pairs {
		key, ok := pair.Key.(*ast.StringNode)
		if !ok || !reasonKey(key.Value) {
			return "", "", "", fmt.Errorf("line %d: %s: %w", line(pair.Key), keyReason, ErrUnknownKey)
		}

		// key.Value is one of the constants here, so naming it quotes
		// nothing the file chose.
		if _, dup := values[key.Value]; dup {
			return "", "", "", fmt.Errorf("line %d: %s.%s: %w", line(pair.Key), keyReason, key.Value, ErrDuplicateKey)
		}

		v, ok := pair.Value.(*ast.StringNode)
		if !ok {
			return "", "", "", fmt.Errorf("line %d: %s.%s %w", line(pair.Value), keyReason, key.Value, reasonErrs[key.Value])
		}

		values[key.Value] = v
	}

	return reasonValues(n, values)
}

// reasonValues checks the values of the reason mapping against each other.
func reasonValues(n ast.Node, values map[string]*ast.StringNode) (string, string, string, error) {
	model, provider, baseURL := DefaultModel, ProviderAnthropic, ""

	if v := values[keyProvider]; v != nil {
		if v.Value != ProviderAnthropic && v.Value != ProviderOpenAI {
			return "", "", "", fmt.Errorf("line %d: %s.%s %w", line(v), keyReason, keyProvider, ErrProvider)
		}

		provider = v.Value
	}

	if v := values[keyBaseURL]; v != nil {
		if !ValidBaseURL(v.Value) {
			return "", "", "", fmt.Errorf("line %d: %s.%s %w", line(v), keyReason, keyBaseURL, ErrBaseURL)
		}

		baseURL = v.Value
	}

	pattern := modelPattern
	if provider == ProviderOpenAI {
		pattern = openAIModelPattern
	}

	if v := values[keyModel]; v != nil {
		if !pattern.MatchString(v.Value) {
			return "", "", "", fmt.Errorf("line %d: %s.%s %w", line(v), keyReason, keyModel, ErrModel)
		}

		model = v.Value
	}

	// The default model is a Claude name, so provider openai must name its
	// own, and an Anthropic config has no base URL to send the key to.
	if (provider == ProviderOpenAI) != (baseURL != "") || (provider == ProviderOpenAI && values[keyModel] == nil) {
		return "", "", "", fmt.Errorf("line %d: %s %w", line(n), keyReason, ErrEndpoint)
	}

	return model, provider, baseURL, nil
}

// reasonKey reports whether k is a key of the reason mapping.
func reasonKey(k string) bool {
	return k == keyModel || k == keyProvider || k == keyBaseURL
}

// reasonErrs is the error for a reason value that is not a string.
//
//nolint:gochecknoglobals // a fixed table, never written.
var reasonErrs = map[string]error{keyModel: ErrModel, keyProvider: ErrProvider, keyBaseURL: ErrBaseURL}

// mapping returns the pairs of the top-level mapping.
func mapping(body ast.Node) ([]*ast.MappingValueNode, error) {
	switch n := body.(type) {
	case *ast.MappingNode:
		return n.Values, nil
	case *ast.MappingValueNode:
		return []*ast.MappingValueNode{n}, nil
	case *ast.CommentGroupNode, *ast.CommentNode:
		return nil, ErrMissingVersion
	default:
		return nil, fmt.Errorf("line %d: %w", line(body), ErrNotMapping)
	}
}

// refuser walks the document and stops at the first anchor, alias or tag.
type refuser struct {
	err error
}

// Visit implements ast.Visitor.
func (r *refuser) Visit(n ast.Node) ast.Visitor {
	if r.err != nil || n == nil {
		return nil
	}

	switch n.(type) {
	case *ast.AnchorNode, *ast.AliasNode:
		r.err = fmt.Errorf("line %d: %w", line(n), ErrAnchor)
	case *ast.TagNode, *ast.DirectiveNode:
		r.err = fmt.Errorf("line %d: %w", line(n), ErrTag)
	}

	if r.err != nil {
		return nil
	}

	return r
}

// line is the line a node starts on, or 0 when the parser gave it no token.
func line(n ast.Node) int {
	if n == nil {
		return 0
	}

	return tokenLine(n.GetToken())
}

// docLine is the line a document starts on: its --- marker, else its body.
// DocumentNode.GetToken cannot be used: it dereferences a missing marker.
func docLine(d *ast.DocumentNode) int {
	if d.Start != nil {
		return tokenLine(d.Start)
	}

	return line(d.Body)
}

func tokenLine(t *token.Token) int {
	if t == nil || t.Position == nil {
		return 0
	}

	return t.Position.Line
}

// syntaxError keeps the line of a parser error and drops its message, which
// can quote the source.
func syntaxError(err error) error {
	var tok interface{ GetToken() *token.Token }
	if errors.As(err, &tok) {
		if l := tokenLine(tok.GetToken()); l > 0 {
			return fmt.Errorf("line %d: %w", l, ErrSyntax)
		}
	}

	return ErrSyntax
}
