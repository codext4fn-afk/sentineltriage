// Package drift analyzes infrastructure-as-code for insecure defaults:
// Dockerfiles and Kubernetes manifests. Findings describe weakened posture,
// not observed intrusion, so most carry low-to-medium confidence and map to
// ATT&CK only where the setting directly grants an adversary capability.
package drift

import (
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/codext4fn-afk/sentineltriage/internal/audit/afind"
	"github.com/codext4fn-afk/sentineltriage/internal/audit/walker"
	"github.com/codext4fn-afk/sentineltriage/internal/finding"
)

// Dockerfile analyzes Dockerfiles for unpinned bases, root execution, and
// remote-code-into-shell patterns.
type Dockerfile struct{}

// Name implements audit.Analyzer.
func (Dockerfile) Name() string { return "drift.dockerfile" }

// Applies matches files named Dockerfile or Containerfile, with or without a
// stage suffix (Dockerfile.ci, api.Dockerfile). Lowercase spellings that the
// Docker CLI and editors accept are matched too, except for the bare prefix:
// dockerfile.go is source code.
func (Dockerfile) Applies(rel string) bool {
	b := path.Base(rel)
	return b == "Dockerfile" || b == "Containerfile" || b == "dockerfile" ||
		strings.HasPrefix(b, "Dockerfile.") || strings.HasPrefix(b, "Containerfile.") ||
		strings.HasSuffix(b, ".Dockerfile") || strings.HasSuffix(b, ".dockerfile")
}

type instruction struct {
	cmd  string // uppercased keyword, e.g. FROM
	args string // remainder, continuations joined
	line int    // 1-based line of the keyword
	// script is the body of a heredoc that RUN hands to a shell.
	script string
}

var (
	reDigest = regexp.MustCompile(`@sha256:[0-9a-f]{64}`)
	// The shell may sit behind sudo with options, behind variable assignments,
	// or be named by path, as in most vendors' "| sudo -E bash -" one-liners.
	rePipeShell = regexp.MustCompile(`\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+(-u\s+\S+\s+|-\S+\s+)*)?(\w+=\S*\s+)*(/\S*/)?(ba|da|z|a)?sh\b`)
	reRootUser  = regexp.MustCompile(`^(0|root)(:|$)`)
	// A heredoc marker starts a word, which keeps shell arithmetic such as
	// $((1<<N)) and here-strings (<<<) out.
	reHeredoc     = regexp.MustCompile(`(?:^|\s)\d*<<(-?)(?:"([^"\s]+)"|'([^'\s]+)'|([A-Za-z_][\w.-]*))`)
	reShellScript = regexp.MustCompile(`^(<<|(/\S*/)?(ba|da|z|a)?sh\s)`)
)

// stage is the USER in effect at the end of a build stage.
type stage struct {
	user string
	line int // of the USER instruction, or of FROM when there is none
}

// Analyze implements audit.Analyzer.
func (Dockerfile) Analyze(f walker.File, emit func(finding.Finding)) {
	instrs := parse(f.Content)

	// Root-execution analysis is per final stage: a build stage running as
	// root is irrelevant if the runtime stage drops privilege. A stage built
	// on an earlier one inherits its USER.
	var cur stage
	var curName string
	stages := map[string]stage{}
	args := map[string]string{} // ARG defaults visible to FROM
	seenFrom := false

	for _, in := range instrs {
		switch in.cmd {
		case "ARG":
			if !seenFrom {
				declareArgs(in.args, args)
			}
		case "FROM":
			if curName != "" {
				stages[curName] = cur
			}
			seenFrom = true
			_, fields := splitFlags(in.args)
			cur, curName = stage{line: in.line}, ""
			if len(fields) == 0 {
				continue
			}
			if len(fields) >= 3 && strings.EqualFold(fields[1], "as") {
				curName = strings.ToLower(fields[2])
			}
			ref, known := expandArgs(fields[0], args)
			if parent, ok := stages[strings.ToLower(ref)]; ok {
				if parent.user != "" {
					cur = parent
				}
				continue
			}
			// scratch is the empty image and cannot be pinned. A reference
			// built from an ARG without a default is chosen by the caller.
			if ref == "scratch" || !known || reDigest.MatchString(ref) {
				continue
			}
			if tag := imageTag(ref); tag == "" || tag == "latest" {
				emit(afind.New("drift.dockerfile.unpinned-base",
					"Base image is not pinned to a digest or version",
					finding.SeverityMedium, finding.ConfidenceHigh).
					Path(f.Rel).Line(in.line).Evidence("image", clip(fields[0])).
					Fix("Pin the base image to an immutable digest, e.g. FROM image@sha256:<digest>, so rebuilds are reproducible and cannot be silently repointed.").Done())
			}
		case "USER":
			cur = stage{user: strings.Trim(firstField(in.args), `"'`), line: in.line}
		case "ADD":
			flags, fields := splitFlags(in.args)
			if len(fields) < 2 || slices.ContainsFunc(flags, func(s string) bool { return strings.HasPrefix(s, "--checksum=") }) {
				continue
			}
			for _, src := range fields[:len(fields)-1] {
				url := strings.Trim(src, `[]",`)
				if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
					continue
				}
				emit(afind.New("drift.dockerfile.add-url",
					"ADD fetches from a URL without integrity verification",
					finding.SeverityMedium, finding.ConfidenceHigh).
					Path(f.Rel).Line(in.line).Evidence("url", clip(url)).
					Fix("Replace ADD <url> with a RUN that downloads and verifies a checksum, or vendor the artifact and use COPY.").Done())
			}
		case "RUN":
			snippet := in.args
			if !rePipeShell.MatchString(snippet) {
				snippet = rePipeShell.FindString(in.script)
			}
			if snippet != "" {
				emit(afind.New("drift.dockerfile.remote-exec",
					"RUN pipes a downloaded script straight into a shell",
					finding.SeverityMedium, finding.ConfidenceMedium).
					Path(f.Rel).Line(in.line).Evidence("snippet", clip(snippet)).Tech("T1059.004").
					Fix("Download to a file, verify its checksum or signature, then execute it.").Done())
			}
		}
	}

	if seenFrom && (cur.user == "" || reRootUser.MatchString(cur.user)) {
		emit(afind.New("drift.dockerfile.root-user",
			"Container's final stage runs as root",
			finding.SeverityHigh, finding.ConfidenceMedium).
			Path(f.Rel).Line(cur.line).Evidence("user", orNone(cur.user)).Tech("T1611").
			Fix("Add a non-root USER to the final stage; combine with a read-only root filesystem and dropped Linux capabilities at runtime.").Done())
	}
}

// parse tokenizes a Dockerfile into instructions, joining backslash line
// continuations, skipping comments, and consuming heredoc bodies so that their
// lines are not read as instructions. Line numbers refer to the keyword line.
func parse(content []byte) []instruction {
	var out []instruction
	lines := strings.Split(string(content), "\n")
	for i := 0; i < len(lines); i++ {
		joined, more := continued(lines[i])
		if joined == "" || strings.HasPrefix(joined, "#") {
			continue
		}
		start := i + 1
		for more && i+1 < len(lines) {
			i++
			// Comments and blank lines do not end a continuation.
			next, cont := continued(lines[i])
			if next == "" && !cont || strings.HasPrefix(next, "#") {
				continue
			}
			joined += " " + next
			more = cont
		}
		in := instruction{line: start}
		if j := strings.IndexAny(joined, " \t"); j >= 0 {
			in.cmd, in.args = joined[:j], strings.TrimSpace(joined[j:])
		} else {
			in.cmd = joined
		}
		in.cmd = strings.ToUpper(in.cmd)
		switch in.cmd {
		case "RUN", "COPY", "ADD":
			body, n := heredocs(in.args, lines[i+1:])
			i += n
			if in.cmd == "RUN" {
				if _, fields := splitFlags(in.args); reShellScript.MatchString(strings.Join(fields, " ")) {
					in.script = body
				}
			}
		}
		out = append(out, in)
	}
	return out
}

// continued trims a line and reports whether a trailing backslash joins it to
// the next one.
func continued(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if s, ok := strings.CutSuffix(line, "\\"); ok {
		return s, true
	}
	return line, false
}

// heredocs returns the bodies of the heredocs opened in args and the number of
// lines they occupy. If a terminator is missing, nothing is consumed: the
// marker was something else, and swallowing the rest of the file would hide it.
func heredocs(args string, lines []string) (body string, n int) {
	var b strings.Builder
	for _, m := range reHeredoc.FindAllStringSubmatch(args, -1) {
		delim := m[2] + m[3] + m[4]
		for ; ; n++ {
			if n == len(lines) {
				return "", 0
			}
			l := strings.TrimSuffix(lines[n], "\r")
			if m[1] == "-" {
				l = strings.TrimLeft(l, "\t")
			}
			if l == delim {
				n++
				break
			}
			if s, ok := continued(l); ok {
				b.WriteString(s + " ")
			} else {
				b.WriteString(l + "\n")
			}
		}
	}
	return b.String(), n
}

// splitFlags separates leading --name=value options from the other words.
func splitFlags(s string) (flags, fields []string) {
	fields = strings.Fields(s)
	for len(fields) > 0 && strings.HasPrefix(fields[0], "--") {
		flags, fields = append(flags, fields[0]), fields[1:]
	}
	return flags, fields
}

// declareArgs records the defaults in one ARG instruction.
func declareArgs(s string, args map[string]string) {
	for _, decl := range strings.Fields(s) {
		name, def, ok := strings.Cut(decl, "=")
		if !ok {
			continue
		}
		if v, known := expandArgs(strings.Trim(def, `"'`), args); known {
			args[name] = v
		}
	}
}

// expandArgs substitutes $NAME, ${NAME}, and ${NAME:-default}. known is false
// if a variable has no value here.
func expandArgs(s string, args map[string]string) (out string, known bool) {
	known = true
	out = os.Expand(s, func(expr string) string {
		name, def, hasDef := strings.Cut(expr, ":-")
		if v := args[name]; v != "" {
			return v
		}
		if !hasDef {
			known = false
		}
		return def
	})
	return out, known
}

func firstField(s string) string {
	if fs := strings.Fields(s); len(fs) > 0 {
		return fs[0]
	}
	return ""
}

// imageTag returns the tag portion of an image reference, or "" if untagged.
// A ':' inside a registry host:port is distinguished from a tag separator by
// requiring the tag portion to contain no '/'.
func imageTag(ref string) string {
	ref = strings.SplitN(ref, "@", 2)[0]
	i := strings.LastIndex(ref, ":")
	if i < 0 || strings.Contains(ref[i+1:], "/") {
		return ""
	}
	return ref[i+1:]
}

func clip(s string) string {
	const max = 120
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return finding.Truncate(s, max) + "…"
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "(none declared)"
	}
	return s
}
