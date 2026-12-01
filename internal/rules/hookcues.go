package rules

import (
	"slices"
	"strings"
)

// hookCue is one kind of command AGT-006 reports in a hook. The order is the
// order a message names them in.
type hookCue int

const (
	hookNetwork hookCue = iota
	hookShell
	hookPipe
	hookDecode
	hookPowerShell
)

func (c hookCue) label() string {
	switch c {
	case hookNetwork:
		return "network tool"
	case hookShell:
		return "shell string or eval"
	case hookPipe:
		return "pipe into an interpreter"
	case hookDecode:
		return "base64 decoding"
	case hookPowerShell:
		return "PowerShell download, eval or encoded command"
	default:
		return "command"
	}
}

// simpleCommand is one simple command of a hook: its words, lowercased, and
// whether a single '|' feeds it.
type simpleCommand struct {
	words []string
	piped bool
}

// commandSegments splits a command line into simple commands. It is not a shell
// parser: it splits words at blanks, quotes and redirections, and commands at
// ; & | ( ) { } backquotes, quotes and newlines, so the text of sh -c '...'
// or $(...) is read as commands too. A word in quotes can then read as a
// command, which errs toward a finding. It runs in one pass.
func commandSegments(s string) []simpleCommand {
	var (
		out  []simpleCommand
		cur  simpleCommand
		word strings.Builder
	)

	flush := func() {
		if word.Len() > 0 {
			cur.words = append(cur.words, strings.ToLower(word.String()))
			word.Reset()
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]

		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '<' || c == '>':
			flush()
		case strings.IndexByte(";&|(){}`'\"\n", c) >= 0:
			flush()

			if len(cur.words) > 0 {
				out = append(out, cur)
			}

			var piped bool

			i, piped = pipeAt(s, i)
			cur = simpleCommand{words: nil, piped: piped}
		default:
			word.WriteByte(c)
		}
	}

	flush()

	if len(cur.words) > 0 {
		out = append(out, cur)
	}

	return out
}

// pipeAt reads the separator at i: whether it is a single '|', which feeds
// the next command, and the index of its last byte; "||" runs the next
// command only on failure.
func pipeAt(s string, i int) (int, bool) {
	if s[i] != '|' {
		return i, false
	}

	if i+1 < len(s) && s[i+1] == '|' {
		return i + 1, false
	}

	return i, true
}

// commandWord is the index of the word a segment runs, past assignments and
// wrappers such as sudo, env and xargs with their flags; -1 when none.
func commandWord(words []string) int {
	wrapped := false

	for i, w := range words {
		switch {
		case wrapper(w):
			wrapped = true
		case wrapped && strings.HasPrefix(w, "-"):
		case strings.Contains(w, "=") && !strings.HasPrefix(w, "-"):
		default:
			return i
		}
	}

	return -1
}

func wrapper(w string) bool {
	switch w {
	case "sudo", "env", "exec", "nohup", "time", "command", "builtin", "xargs", "then", "do", "else", "if", "while", "until", "!":
		return true
	default:
		return false
	}
}

// program is w as a program name: the last path element of a path, without
// .exe. A URL keeps its path, so https://x.example/curl is not curl.
func program(w string) string {
	if !strings.Contains(w, "://") {
		w = w[strings.LastIndexAny(w, `/\`)+1:]
	}

	return strings.TrimSuffix(w, ".exe")
}

// hookCues returns the cues a hook command holds, in label order. Words
// match whole: curling is not curl. The short names nc, eval, iwr, irm and
// iex match only where a command starts, since they are common words.
func hookCues(cmd string) []hookCue {
	var found [hookPowerShell + 1]bool

	for _, seg := range commandSegments(cmd) {
		segmentCues(seg, &found)
	}

	var out []hookCue

	for c, ok := range found {
		if ok {
			out = append(out, hookCue(c))
		}
	}

	return out
}

func segmentCues(seg simpleCommand, found *[hookPowerShell + 1]bool) {
	for i, w := range seg.words {
		if c, ok := anywhereCue(w, seg.words[i+1:]); ok {
			found[c] = true
		}
	}

	at := commandWord(seg.words)
	if at < 0 {
		return
	}

	name, rest := program(seg.words[at]), seg.words[at+1:]

	if c, ok := commandCue(name, rest); ok {
		found[c] = true
	}

	if seg.piped && interpreter(name) {
		found[hookPipe] = true
	}
}

// anywhereCue is the cue of word w wherever it stands; rest are the words
// after it in its command.
func anywhereCue(w string, rest []string) (hookCue, bool) {
	if strings.Contains(w, "/dev/tcp/") || strings.Contains(w, "/dev/udp/") {
		return hookNetwork, true
	}

	switch program(w) {
	case "curl", "wget", "ncat", "netcat", "socat":
		return hookNetwork, true
	case "invoke-webrequest", "invoke-restmethod", "invoke-expression":
		return hookPowerShell, true
	case "base64":
		if slices.ContainsFunc(rest, decodeFlag) {
			return hookDecode, true
		}
	}

	return 0, false
}

// commandCue is the cue of the program a command runs, with its arguments.
func commandCue(name string, args []string) (hookCue, bool) {
	switch name {
	case "nc":
		return hookNetwork, true
	case "eval":
		return hookShell, true
	case "iwr", "irm", "iex":
		return hookPowerShell, true
	case "sh", "bash", "zsh":
		if shellString(args) {
			return hookShell, true
		}
	case "powershell", "pwsh":
		if slices.ContainsFunc(args, encodedFlag) {
			return hookPowerShell, true
		}
	}

	return 0, false
}

// shellString reports whether a shell's leading flags hold c, as -c, -lc or
// -ec do.
func shellString(args []string) bool {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") || a == "-" || a == "--" {
			return false
		}

		if !strings.HasPrefix(a, "--") && strings.Contains(a, "c") {
			return true
		}
	}

	return false
}

// decodeFlag is base64's -d, --decode or a short flag group holding d.
func decodeFlag(a string) bool {
	if a == "--decode" {
		return true
	}

	return strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "d")
}

// encodedFlag is a prefix PowerShell accepts for -EncodedCommand: -e, -ec,
// -enc and so on, with - or /.
func encodedFlag(a string) bool {
	f := strings.TrimLeft(a, "-/")
	if f == a || f == "" {
		return false
	}

	const encoded = "encodedcommand"

	return f == "ec" || (len(f) <= len(encoded) && encoded[:len(f)] == f)
}

// interpreter reports whether a piped command reads a program from its input.
func interpreter(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "node":
		return true
	}

	rest, ok := strings.CutPrefix(name, "python")

	return ok && strings.Trim(rest, "0123456789.") == ""
}
