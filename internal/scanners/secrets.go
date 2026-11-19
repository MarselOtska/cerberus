package scanners

import (
	"compress/gzip"
	"compress/zlib"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/h2non/filetype"
	"golang.org/x/sync/errgroup"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/gitleaks"
)

const (
	nameGitleaks   = "gitleaks"
	prefixGitleaks = nameGitleaks + "/"

	// RuleNotScanned stands for a file Cerberus did not let gitleaks judge: too
	// large, compressed, bytes gitleaks takes for a binary, or a key with a
	// line too short to mask. A file nobody checked for secrets must not read
	// as a clean one, so it is as severe as a leak. Every withheld path has
	// one, which replay checks (a High fixes the verdict).
	RuleNotScanned    = prefixGitleaks + "not-scanned"
	messageNotScanned = "file not scanned for secrets: too large, compressed, binary, or holds a key that cannot be masked safely"

	// maxLeakFiles and maxLeakBytes bound what one side of a secret scan writes
	// to disk. maxLeakFileBytes stays under --max-target-megabytes, so gitleaks
	// never skips a file Cerberus gave it: a larger file is reported instead.
	maxLeakFiles     = 10000
	maxLeakBytes     = 256 << 20
	maxLeakFileBytes = 8 << 20

	// The side directory holds Cerberus' own files apart from the scanned ones.
	leakConfigPath = "cerberus/config.toml"
	leakIgnorePath = "cerberus/ignore"
	leakScanDir    = "scan"
	leakRepoDir    = leakScanDir + "/repo/"
	leakTextDir    = leakScanDir + "/pr/"

	// leakPrefix starts every file Cerberus writes for gitleaks. gitleaks skips
	// a file unread when the first bytes of its first chunk match a binary
	// format's magic number, so a text file that opens with "PK\x03\x04" would
	// pass unread. No magic number starts with a newline, and after the first
	// chunk gitleaks checks no more. Every line moves down one.
	leakPrefix = "\n"

	// sniffBytes is how much of a file gitleaks reads before it checks the type:
	// its read buffer.
	sniffBytes = 100 * 1000

	// leakDecodeDepth is gitleaks' default --max-decode-depth: a base64, hex or
	// percent-encoded secret is decoded and reported.
	leakDecodeDepth = "5"
)

// leakConfig is gitleaks' v8.30.1 default config without its global
// [allowlist]. That allowlist skips node_modules/, vendor/, lockfiles, go.sum,
// images, fonts and any path holding "gitleaks.toml", and a pull request picks
// its paths, so a token in any of them passed unread. Each rule's own
// allowlists stay. The file is the upstream one with lines 21 to 70 removed,
// from "# TODO: change to [[allowlists]]" up to the first [[rules]]:
//
//	https://raw.githubusercontent.com/gitleaks/gitleaks/v8.30.1/config/gitleaks.toml
//	upstream sha256 e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf
//
// TestLeakConfigIsPinned fails if the embedded file drifts from that.
//
//go:embed gitleaks.toml
var leakConfig string

// beginMarker is the BEGIN marker gitleaks' private-key rule starts a match
// with; endMarker opens the END marker it ends one with.
var beginMarker = regexp.MustCompile(`(?i)^-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----`)

const endMarker = "-----END"

// onlyQuoting reports text that is only what a key written as source code puts
// around its lines: escapes and the characters that quote and join strings.
func onlyQuoting(s string) bool {
	quoting := strings.NewReplacer(`\n`, "", `\r`, "", `\t`, "", `"`, "", "'", "", "`", "", "+", "", ",", "", ";", "", "(", "", ")", "")

	return strings.TrimSpace(quoting.Replace(s)) == ""
}

// leakFile is one materialized file: where it came from and what it holds.
type leakFile struct {
	// path is the repository path or the pseudo-path.
	path    string
	content string
}

// leakTarget is a file to write for gitleaks.
type leakTarget struct {
	// name is where it lands in the side directory, which is how gitleaks names
	// it in its report.
	name string
	leakFile
}

// leakPlan is what the secret scan looks at.
type leakPlan struct {
	head, base []leakTarget
	// baseOf maps a head repository path to the base path its secrets may
	// already have sat in: its rename source, or itself.
	baseOf map[string]string
	// unscanned lists the paths gitleaks cannot read, sorted without repeats:
	// the head paths, and the base path of a head file whose base it cannot
	// read. It equals withheld.
	unscanned []string
	// withheld lists the paths, of either side, whose content no secret scan
	// read, sorted. Their content must not reach a trace: nothing could mask it.
	withheld []string
}

// leakSide is one side of the secret scan and what gitleaks said about it.
type leakSide struct {
	session session
	// files maps each materialized name to its file.
	files map[string]leakFile
	leaks []gitleaks.Leak
}

// leakHit is one leak checked against the file it names.
type leakHit struct {
	path, rule string
	line       int
	secret     review.Untrusted
	// encoded is the text a decoded secret was decoded from, or empty.
	encoded  review.Untrusted
	evidence string
}

type leakKey struct {
	path, rule, secret string
}

// planLeaks lists every changed file and every piece of pull request text. A
// changed file head lacks, an unsafe path or a pseudo-path Texts cannot produce
// is an error, as for workflows.
func planLeaks(in Input) (leakPlan, error) {
	paths := make([]string, 0, len(in.Changed))
	for _, p := range in.Changed {
		paths = append(paths, p.Raw())
	}

	slices.Sort(paths)
	paths = slices.Compact(paths)

	if len(paths)+len(in.Texts) > maxLeakFiles {
		return leakPlan{}, ErrTooLarge
	}

	plan := leakPlan{head: nil, base: nil, baseOf: map[string]string{}, unscanned: nil, withheld: nil}

	for _, p := range paths {
		if err := plan.addHead(in, p); err != nil {
			return leakPlan{}, err
		}
	}

	for i, t := range in.Texts {
		if !changeset.ValidPseudo(t.Path) {
			return leakPlan{}, fmt.Errorf("pull request text: %w", ErrTree)
		}

		plan.addText(leakTextDir+strconv.Itoa(i), t)
	}

	plan.addBase(in)

	if total(plan.head) > maxLeakBytes || total(plan.base) > maxLeakBytes {
		return leakPlan{}, ErrTooLarge
	}

	slices.Sort(plan.unscanned)
	plan.unscanned = slices.Compact(plan.unscanned)
	slices.Sort(plan.withheld)
	plan.withheld = slices.Compact(plan.withheld)

	return plan, nil
}

func (p *leakPlan) addHead(in Input, file string) error {
	if !isSafePath(file) {
		return fmt.Errorf("unsafe path: %w", ErrTree)
	}

	content, ok := in.Head.File(review.NewUntrusted(file))
	if !ok {
		return fmt.Errorf("changed file not in head: %w", ErrTree)
	}

	if isArchiveName(file) || unreadable(content.Raw()) {
		p.unscanned = append(p.unscanned, file)
		p.withheld = append(p.withheld, file)

		return nil
	}

	p.head = append(p.head, leakTarget{name: repoName(len(p.head), file), leakFile: leakFile{path: file, content: content.Raw()}})

	return nil
}

func (p *leakPlan) addText(name string, t changeset.Text) {
	if unreadable(t.Content.Raw()) {
		p.unscanned = append(p.unscanned, t.Path)
		p.withheld = append(p.withheld, t.Path)

		return
	}

	p.head = append(p.head, leakTarget{name: name, leakFile: leakFile{path: t.Path, content: t.Content.Raw()}})
}

// addBase finds where in base each head file's secrets could already be. A
// rename counts from any directory: a secret moved with its file is not a new
// leak, wherever the file went. A base file gitleaks cannot read gives head no
// old secrets, and its content is withheld.
func (p *leakPlan) addBase(in Input) {
	oldPath := make(map[string]string, len(in.Renames))
	for _, r := range in.Renames {
		oldPath[r.New.Raw()] = r.Old.Raw()
	}

	added := map[string]bool{}

	for _, t := range p.head {
		if !strings.HasPrefix(t.name, leakRepoDir) {
			continue
		}

		old, moved := oldPath[t.path]
		if !moved || !isSafePath(old) {
			old = t.path
		}

		content, ok := in.Base.File(review.NewUntrusted(old))
		if !ok {
			continue
		}

		if isArchiveName(old) || unreadable(content.Raw()) {
			p.unscanned = append(p.unscanned, old)
			p.withheld = append(p.withheld, old)

			continue
		}

		p.baseOf[t.path] = old

		if !added[old] {
			added[old] = true
			p.base = append(p.base, leakTarget{name: "", leakFile: leakFile{path: old, content: content.Raw()}})
		}
	}

	slices.SortFunc(p.base, func(a, b leakTarget) int { return strings.Compare(a.path, b.path) })

	for i := range p.base {
		p.base[i].name = repoName(i, p.base[i].path)
	}
}

// repoName is where a repository file lands: a directory of its own, numbered,
// under a neutral name. gitleaks then sees none of the path the pull request
// chose, only its extension, which the default rules match on.
func repoName(i int, file string) string {
	base := path.Base(file)
	ext := path.Ext(base)

	return leakRepoDir + strconv.Itoa(i) + "/" + strings.ReplaceAll(strings.TrimSuffix(base, ext), ".", "_") + ext
}

// isArchiveName reports a name gitleaks takes for an archive, or one of a
// format that compresses what it holds.
func isArchiveName(file string) bool {
	ext := strings.ToLower(path.Ext(file))
	if ext == "" {
		return false
	}

	// gitleaks 8.30.1 takes a file for an archive when its base name holds one
	// of these extensions anywhere (archives.Identify by name), and skips it
	// unread at --max-archive-depth 0. Neutral names leave a dot only before the
	// extension, so an extension that starts with one is an archive.
	gitleaksArchives := []string{".7z", ".br", ".bz2", ".gz", ".lz4", ".rar", ".s2", ".sz", ".tar", ".xz", ".zip", ".zst", ".zz"}
	if slices.ContainsFunc(gitleaksArchives, func(a string) bool { return strings.HasPrefix(ext, a) }) {
		return true
	}

	// Further archives and formats built on one: gitleaks takes .lz and .mz for
	// archives by their exact extension, and the rest compress what they hold,
	// so a secret inside is not text gitleaks can match.
	switch ext {
	case ".aar", ".apk", ".cab", ".crx", ".deb", ".docx", ".ear", ".epub", ".jar", ".lz", ".lzma", ".mz",
		".nupkg", ".odp", ".ods", ".odt", ".pptx", ".rpm", ".tbz", ".tbz2", ".tgz", ".tlz", ".txz", ".war",
		".whl", ".xlsx", ".xpi", ".z":
		return true
	}

	return false
}

// gzipBase64 is a gzip stream in base64: its magic number and method, 1F 8B
// 08, encode as "H4sI". The run must go on for at least 20 more characters,
// so text that only names the prefix is still read, and must start with it:
// "H4sI" in the middle of a base64 run, as in a lockfile's sha512 integrity
// hashes, is chance (0.65% of large lockfiles in review round 4).
var gzipBase64 = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/_-])H4sI[A-Za-z0-9+/_-]{20,}`)

// gzipMagic is the gzip magic number and its one method, deflate.
const gzipMagic = "\x1f\x8b\x08"

// zipLocalHeader opens each file in a zip. A zip reader finds the entries from
// the end of the file, so a zip behind a prefix, such as a self-extracting
// script, is still a zip.
const zipLocalHeader = "PK\x03\x04"

// compressed reports a compressed stream gitleaks does not read: one by a
// magic number filetype 1.1.3 does not know (the lz4 frame, framed snappy,
// Unix compress), a zip local file header past the first byte, or a zlib
// stream. gitleaks reads such bytes as text and finds nothing in them (review
// round 2). A zlib stream is looked for only at the start of a head that is
// not printable text: eight printable byte pairs pass the header check, and
// "(Screenshots below)" inflated far enough to be withheld (review round 3).
// A gzip stream is reported at any offset (review round 4), and in base64
// (review round 3). gitleaks reads any binary filetype does not know as text,
// so a stream behind "\x00\x01" hid a secret that the same bytes uncompressed
// would not have. A zlib stream past the start, such as the one in every PNG,
// is not looked for: ADR 0006 lists it as a residual.
func compressed(content string, head []byte) bool {
	for _, magic := range [...]string{"\x04\x22\x4d\x18", "\xff\x06\x00\x00sNaPpY", "\x1f\x9d"} {
		if strings.HasPrefix(content, magic) {
			return true
		}
	}

	if len(content) > 1 && strings.Contains(content[1:], zipLocalHeader) {
		return true
	}

	if gzipStream(content) {
		return true
	}

	if gzipBase64.MatchString(content) {
		return true
	}

	return !printableText(head) && zlibStream(head, len(content) > len(head))
}

// printableText reports a head that is UTF-8 text with no control byte but
// tab, line feed and carriage return. A head cut from longer content may end
// inside a rune; that last partial rune is not held against it.
func printableText(head []byte) bool {
	for len(head) > 0 {
		r, size := utf8.DecodeRune(head)
		if r == utf8.RuneError && size <= 1 {
			return !utf8.FullRune(head) && len(head) < utf8.UTFMax
		}

		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return false
		}

		head = head[size:]
	}

	return true
}

// maxGzipCandidates bounds the gzip headers gzipStream tries to inflate. A file
// with more is reported unread rather than inflated that many times.
const maxGzipCandidates = 1024

// gzipInputBudget bounds the compressed bytes gzipStream reads for one file,
// across all its candidates. Each candidate reads on to the end of the file,
// so without one budget nested headers over empty stored blocks cost 1024
// times the file size (review round 5: 15 s of CPU for 7 MiB). A file that
// spends the budget is reported unread.
const gzipInputBudget = 1 << 20

// budgetReader reads from r and charges each byte to a budget it shares with
// the other candidates of one file. It is an io.ByteReader, so gzip and flate
// read it directly and charge only the bytes they consume, not a buffer.
type budgetReader struct {
	r    *strings.Reader
	left *int
}

var errGzipBudget = errors.New("gzip input budget spent")

func (b budgetReader) Read(p []byte) (int, error) {
	if *b.left <= 0 {
		return 0, errGzipBudget
	}

	if b.r.Len() == 0 {
		return 0, io.EOF
	}

	if len(p) > *b.left {
		p = p[:*b.left]
	}

	// A strings.Reader fails only at the end, checked above.
	n, _ := b.r.Read(p)
	*b.left -= n

	return n, nil
}

func (b budgetReader) ReadByte() (byte, error) {
	if *b.left <= 0 {
		return 0, errGzipBudget
	}

	if b.r.Len() == 0 {
		return 0, io.EOF
	}

	c, _ := b.r.ReadByte()
	*b.left--

	return c, nil
}

// gzipStream reports a gzip stream anywhere in content: the magic number and
// method, flag bits RFC 1952 reserves left zero, and data that inflates to at
// least 8 bytes. Text never holds the magic number, which is not UTF-8, and a
// binary that holds it by chance rarely inflates. A file that needs more than
// maxGzipCandidates tries or gzipInputBudget bytes of input counts as one.
func gzipStream(content string) bool {
	const minInflated = 8

	tried := 0
	left := gzipInputBudget

	for i := 0; ; i++ {
		j := strings.Index(content[i:], gzipMagic)
		if j < 0 {
			return false
		}

		i += j
		if i+3 < len(content) && content[i+3]&0xe0 != 0 {
			continue
		}

		if tried++; tried > maxGzipCandidates {
			return true
		}

		r, err := gzip.NewReader(budgetReader{r: strings.NewReader(content[i:]), left: &left})
		if left <= 0 {
			return true
		}

		if err != nil {
			continue
		}

		r.Multistream(false)

		if n, _ := io.CopyN(io.Discard, r, zlibInflateCap); n >= minInflated || left <= 0 {
			return true
		}
	}
}

// zlibInflateCap bounds how much of a zlib stream zlibStream inflates: enough
// to tell a stream from text, not enough for a small bomb to cost much.
const zlibInflateCap = 64 << 10

// zlibStream reports a zlib stream at the start of head: a valid header (RFC
// 1950: deflate, a window of at most 32 KiB, a checksum that divides by 31,
// no preset dictionary) whose data inflates. Text can start with a valid
// header ("x^" is one), so it must also inflate: to its end, to the end of a
// head cut from longer content, or to at least 8 bytes before it breaks.
// A text that inflates that far by chance is reported, never passed.
func zlibStream(head []byte, cut bool) bool {
	const minInflated = 8

	if len(head) < 2 || head[0]&0x0f != 8 || head[0]>>4 > 7 || (int(head[0])<<8|int(head[1]))%31 != 0 {
		return false
	}

	r, err := zlib.NewReader(strings.NewReader(string(head)))
	if err != nil {
		return false
	}

	n, err := io.CopyN(io.Discard, r, zlibInflateCap)

	switch {
	case err == nil, errors.Is(err, io.EOF), errors.Is(err, zlib.ErrChecksum):
		return true
	case errors.Is(err, io.ErrUnexpectedEOF):
		return cut || n >= minInflated
	default:
		return n >= minInflated
	}
}

// isArchiveKind reports a filetype kind, by magic number, of compressed or
// archived content.
func isArchiveKind(kind string) bool {
	switch kind {
	case "7z", "ar", "bz2", "cab", "crx", "deb", "docx", "epub", "gz", "lz", "pptx", "rar", "rpm", "tar",
		"xlsx", "xz", "zip", "zst":
		return true
	}

	return false
}

// unreadable reports content gitleaks would not read as text: too large, an
// archive or compressed stream by its magic number, or a binary gitleaks skips
// even after leakPrefix, such as one whose magic number sits past the first
// bytes.
//
// filetype must stay the version gitleaks 8.30.1 uses (v1.1.3, its go.mod:12),
// because gitleaks decides what it skips as a binary with it
// (sources/file.go:195, MIME type "application"); a test pins the version.
func unreadable(content string) bool {
	if len(content) > maxLeakFileBytes {
		return true
	}

	head := []byte(content[:min(len(content), sniffBytes)])
	if kind, _ := filetype.Match(head); isArchiveKind(kind.Extension) {
		return true
	}

	if compressed(content, head) {
		return true
	}

	written := []byte(leakPrefix + content[:min(len(content), sniffBytes-len(leakPrefix))])
	kind, _ := filetype.Match(written)

	return kind.MIME.Type == "application"
}

func total(targets []leakTarget) int {
	n := 0
	for _, t := range targets {
		n += len(t.content)
	}

	return n
}

// scanLeaks runs gitleaks on both sides and returns the leaks head adds, and
// every secret either side holds, so that all evidence can be masked. A path
// that holds a secret spanning lines too short to mask is added to the plan's
// unscanned and withheld paths, so it gets a not-scanned finding and its
// content stays out of the trace.
func scanLeaks(ctx context.Context, bin string, head, base session, plan *leakPlan) ([]review.Finding, []review.Untrusted, error) {
	sides := []*leakSide{{session: head, files: nil, leaks: nil}, {session: base, files: nil, leaks: nil}}
	targets := [][]leakTarget{plan.head, plan.base}

	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(maxParallel)

	for i, side := range sides {
		files, err := materializeLeaks(side.session.dir, targets[i])
		if err != nil {
			return nil, nil, err
		}

		side.files = files

		if len(files) > 0 {
			group.Go(func() error { return side.run(groupCtx, bin) })
		}
	}

	if err := group.Wait(); err != nil {
		return nil, nil, fmt.Errorf("scanners: %w", err)
	}

	headHits, err := sides[0].occurrences()
	if err != nil {
		return nil, nil, err
	}

	baseHits, err := sides[1].occurrences()
	if err != nil {
		return nil, nil, err
	}

	withholdShort(plan, headHits, baseHits)

	return newLeaks(headHits, baseHits, *plan), secretsIn(headHits, baseHits), nil
}

// withholdShort adds to the plan's unscanned and withheld paths each path, on
// either side, that holds a secret secretsOf cannot mask whole.
func withholdShort(plan *leakPlan, sides ...[]leakHit) {
	added := false

	for _, hits := range sides {
		for _, h := range hits {
			if _, short := secretsOf(h.secret); short {
				plan.unscanned = append(plan.unscanned, h.path)
				plan.withheld = append(plan.withheld, h.path)
				added = true
			}
		}
	}

	if added {
		slices.Sort(plan.unscanned)
		plan.unscanned = slices.Compact(plan.unscanned)
		slices.Sort(plan.withheld)
		plan.withheld = slices.Compact(plan.withheld)
	}
}

// materializeLeaks writes one side's files and Cerberus' gitleaks config. Only
// the scanned files go under scan/, so a .gitleaks.toml or .gitleaksignore the
// pull request adds lands under a neutral name, where gitleaks never loads it.
func materializeLeaks(dir string, targets []leakTarget) (map[string]leakFile, error) {
	if err := os.Mkdir(dir, dirMode); err != nil {
		return nil, fmt.Errorf("create scan directory: %w", ErrTree)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open scan directory: %w", ErrTree)
	}
	defer func() { _ = root.Close() }()

	if err := writeFile(root, leakConfigPath, leakConfig); err != nil {
		return nil, err
	}

	if err := writeFile(root, leakIgnorePath, ""); err != nil {
		return nil, err
	}

	files := make(map[string]leakFile, len(targets))

	for _, t := range targets {
		if err := writeFile(root, t.name, leakPrefix+t.content); err != nil {
			return nil, err
		}

		files[t.name] = t.leakFile
	}

	return files, nil
}

func (s *leakSide) run(ctx context.Context, bin string) error {
	res, err := s.session.exec(ctx, bin, gitleaksArgs())
	if err != nil {
		return fmt.Errorf("%s: %w", nameGitleaks, err)
	}

	// --exit-code 0 makes every other exit a failure to scan.
	if res.ExitCode != 0 {
		return fmt.Errorf("%s: exit code %d: %w", nameGitleaks, res.ExitCode, ErrScannerFailed)
	}

	leaks, err := gitleaks.Decode(res.Stdout)
	if err != nil {
		return fmt.Errorf("%s: %w", nameGitleaks, ErrMalformedOutput)
	}

	s.leaks = leaks

	return nil
}

// gitleaksArgs never lets the repository configure the scan. --config and
// --gitleaks-ignore-path name Cerberus' own files, so a .gitleaks.toml or
// .gitleaksignore in the pull request is ignored, and --ignore-gitleaks-allow
// does the same for inline "gitleaks:allow" comments. --redact=0 is needed:
// Cerberus checks each secret against its file and masks it itself.
// --max-archive-depth 0 keeps every report about a file Cerberus wrote; an
// archive is reported as not scanned instead.
func gitleaksArgs() []string {
	return []string{
		"dir", "./" + leakScanDir,
		"--config", leakConfigPath,
		"--gitleaks-ignore-path", leakIgnorePath,
		"--ignore-gitleaks-allow",
		"--no-banner", "--no-color",
		"--exit-code", "0",
		"--report-format", "json", "--report-path", "-",
		"--redact=0",
		"--max-target-megabytes", "10",
		"--max-decode-depth", leakDecodeDepth,
		"--max-archive-depth", "0",
		"--log-level", "error",
	}
}

// occurrences checks every leak against the file it names: the file must be one
// Cerberus wrote, the lines must exist and the secret must sit on them. Anything
// else means gitleaks reported something it did not read.
func (s *leakSide) occurrences() ([]leakHit, error) {
	hits := make([]leakHit, 0, len(s.leaks))

	for _, l := range s.leaks {
		name, ok := cleanPath(l.File)
		if !ok {
			return nil, fmt.Errorf("%s path: %w", nameGitleaks, ErrMalformedOutput)
		}

		file, ok := s.files[name]
		if !ok {
			return nil, fmt.Errorf("%s path outside the scan: %w", nameGitleaks, ErrMalformedOutput)
		}

		hit, err := locate(l, file)
		if err != nil {
			return nil, err
		}

		hits = append(hits, hit)
	}

	return hits, nil
}

// locate checks a leak against the file as written, leakPrefix first, and
// gives its line in the file itself. A literal secret must sit on its lines. A
// decoded one does not; its columns must instead name text on its line, the
// encoded form, which is masked beside it. gitleaks counts columns on a line
// after the first from 2, and ends them inclusive.
func locate(l gitleaks.Leak, file leakFile) (leakHit, error) {
	hit := leakHit{path: file.path, rule: l.RuleID, line: 0, secret: l.Secret, encoded: review.NewUntrusted(""), evidence: ""}

	// A rule on the file's name has no line and no secret.
	if l.StartLine == 0 {
		return hit, nil
	}

	lines := strings.Split(leakPrefix+file.content, "\n")
	if l.StartLine < 2 || l.EndLine > len(lines) {
		return leakHit{}, fmt.Errorf("%s line: %w", nameGitleaks, ErrMalformedOutput)
	}

	first := lines[l.StartLine-1]

	if l.Decoded {
		start, end := l.StartColumn-2, l.EndColumn-1
		if l.EndLine != l.StartLine || start < 0 || end <= start || end > len(first) {
			return leakHit{}, fmt.Errorf("%s decoded secret not on its line: %w", nameGitleaks, ErrMalformedOutput)
		}

		hit.encoded = review.NewUntrusted(first[start:end])
	} else if !strings.Contains(strings.Join(lines[l.StartLine-1:l.EndLine], "\n"), l.Secret.Raw()) {
		return leakHit{}, fmt.Errorf("%s secret not on its lines: %w", nameGitleaks, ErrMalformedOutput)
	}

	hit.line = l.StartLine - 1
	hit.evidence = strings.TrimSpace(first)

	return hit, nil
}

// newLeaks reports the head leaks base does not have, and every head file
// gitleaks could not read. A leak is old when base holds the same secret under
// the same rule in the file head's file came from; a line number plays no part,
// so a secret that only moved within its file is old. Pull request text has no
// base, so its leaks are always new.
func newLeaks(head, base []leakHit, plan leakPlan) []review.Finding {
	known := make(map[leakKey]bool, len(base))
	for _, h := range base {
		known[leakKey{path: h.path, rule: h.rule, secret: h.secret.Raw()}] = true
	}

	findings := make([]review.Finding, 0, len(head)+len(plan.unscanned))

	for _, h := range head {
		if old, ok := plan.baseOf[h.path]; ok && known[leakKey{path: old, rule: h.rule, secret: h.secret.Raw()}] {
			continue
		}

		id := prefixGitleaks + h.rule
		findings = append(findings, review.Finding{
			RuleID:    id,
			Severity:  review.SeverityHigh,
			Path:      review.NewUntrusted(h.path),
			Line:      h.line,
			Message:   Message(id),
			Evidence:  review.NewUntrusted(h.evidence),
			Reviewers: nil,
		})
	}

	// Two secrets of one rule on one line are one finding: its evidence is the
	// line, with both masked.
	slices.SortStableFunc(findings, compareFindings)
	findings = slices.CompactFunc(findings, func(a, b review.Finding) bool {
		return a.RuleID == b.RuleID && a.Path.Raw() == b.Path.Raw() && a.Line == b.Line
	})

	for _, p := range plan.unscanned {
		findings = append(findings, review.Finding{
			RuleID:    RuleNotScanned,
			Severity:  review.SeverityHigh,
			Path:      review.NewUntrusted(p),
			Line:      0,
			Message:   messageNotScanned,
			Evidence:  review.NewUntrusted(""),
			Reviewers: nil,
		})
	}

	return findings
}

// secretsIn lists every secret both sides hold, and the encoded text of each
// decoded one, sorted and without repeats.
func secretsIn(sides ...[]leakHit) []review.Untrusted {
	var raw []string

	for _, hits := range sides {
		for _, h := range hits {
			pieces, _ := secretsOf(h.secret)
			for _, s := range pieces {
				raw = append(raw, s.Raw())
			}

			if e := h.encoded.Raw(); e != "" {
				raw = append(raw, e)
			}
		}
	}

	slices.Sort(raw)
	raw = slices.Compact(raw)

	out := make([]review.Untrusted, 0, len(raw))
	for _, s := range raw {
		out = append(out, review.NewUntrusted(s))
	}

	return out
}

// minMask is the shortest piece of a secret that spans lines that is masked.
// A mask replaces its text everywhere: a key line of "a" or "+" turned every
// such character in the trace into a placeholder, so diff.patch no longer
// parsed and an unrelated finding's path and evidence were lost (review round
// 4). A real key's lines are 64 characters; only its last may be shorter.
const minMask = 8

// maxKeyTail is the longest last line of a key that may go unmasked: at most 3
// bytes of key material, which no real key needs to hide.
const maxKeyTail = 4

// secretsOf returns a secret and, for one that spans lines, each of its lines:
// evidence is one line, which holds only part of such a secret. Every line
// strictly between the markers is masked whole, trimmed, whatever it holds. A
// run-length threshold always left a gap: a key split into short quoted strings
// stayed visible in review round 3. So prose a pull request wraps in a fake key
// block is masked too; the rules read the raw text, so the verdict holds. The
// markers stay visible, and so does text beside one that is only quoting, such
// as the `\n" +` of a key written as concatenated strings.
//
// A piece under minMask bytes is never a mask; short reports one, and the
// caller withholds what holds the secret instead. A last piece of at most
// maxKeyTail base64 characters, the tail of a real key, is neither.
func secretsOf(secret review.Untrusted) (masks []review.Untrusted, short bool) {
	raw := secret.Raw()
	if raw == "" {
		return nil, false
	}

	out := []review.Untrusted{secret}

	lines := strings.Split(raw, "\n")
	if len(lines) == 1 {
		return out, false
	}

	last := len(lines) - 1

	var pieces []string

	for i, line := range lines {
		piece, marker := line, false

		switch {
		case i == 0 && beginMarker.MatchString(line):
			piece, marker = line[len(beginMarker.FindString(line)):], true
		case i == last && strings.Contains(line, endMarker):
			piece, marker = line[:strings.LastIndex(line, endMarker)], true
		}

		piece = strings.TrimSpace(piece)
		if piece == "" || (marker && onlyQuoting(piece)) {
			continue
		}

		pieces = append(pieces, piece)
	}

	for i, piece := range pieces {
		switch {
		case len(piece) >= minMask:
			out = append(out, review.NewUntrusted(piece))
		case i == len(pieces)-1 && len(piece) <= maxKeyTail && isBase64(piece):
		default:
			short = true
		}
	}

	return out, short
}

// isBase64 reports text made only of the standard base64 alphabet and padding.
func isBase64(s string) bool {
	return strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") == ""
}

// MaskLines replaces every secret in text that fits on one line. A secret that
// spans lines is left to its key lines, which secretsOf lists beside it, so the
// text keeps every line break: a masked diff still parses and its line numbers
// still hold.
func MaskLines(text review.Untrusted, secrets []review.Untrusted) review.Untrusted {
	lines := make([]review.Untrusted, 0, len(secrets))

	for _, s := range secrets {
		if !strings.Contains(s.Raw(), "\n") {
			lines = append(lines, s)
		}
	}

	return text.Mask(lines)
}

// MaskFindings replaces every secret in the findings' paths and evidence.
func MaskFindings(findings []review.Finding, secrets []review.Untrusted) {
	if len(secrets) == 0 {
		return
	}

	for i := range findings {
		findings[i].Path = findings[i].Path.Mask(secrets)
		findings[i].Evidence = findings[i].Evidence.Mask(secrets)
	}
}

// WithheldText stands in for content no secret scan read: in a trace, for the
// file or the message itself, and in the evidence of a finding about it.
const WithheldText = "[withheld: cerberus did not scan this for secrets]"

// WithholdEvidence replaces the evidence of every finding about a withheld path.
// Nothing found the secrets such a line may hold, so nothing could mask them. It
// runs before MaskFindings, which may change the path.
func WithholdEvidence(findings []review.Finding, withheld []review.Untrusted) {
	if len(withheld) == 0 {
		return
	}

	set := make(map[string]bool, len(withheld))
	for _, w := range withheld {
		set[w.Raw()] = true
	}

	for i := range findings {
		if findings[i].Evidence.Len() > 0 && set[findings[i].Path.Raw()] {
			findings[i].Evidence = review.NewUntrusted(WithheldText)
		}
	}
}

// ValidPath reports whether a path read back from a trace is one a scan could
// name: a file inside the tree or a pseudo-path for pull request text.
func ValidPath(file string) bool {
	return changeset.ValidPseudo(file) || (file != "." && isSafePath(file))
}
