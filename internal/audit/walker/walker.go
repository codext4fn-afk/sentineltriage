// Package walker enumerates audit targets under one or more roots. It is the
// single choke point for the resource and safety limits the audit engine
// depends on: file size caps, binary exclusion, and refusal to follow symlinks
// out of the scanned tree.
package walker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Default limits.
const (
	// DefaultMaxFileBytes bounds the content held for any one file. Config
	// files worth auditing are small; the cap stops a multi-gigabyte log from
	// pinning a worker's memory.
	DefaultMaxFileBytes int64 = 2 << 20
	// sniffBytes is how much of a file is inspected for a NUL byte before it
	// is classified as binary and skipped.
	sniffBytes = 8 << 10
)

// File is one text file selected for analysis. Content is already bounded by
// the walker's size cap, so analyzers may hold it without further guarding.
type File struct {
	// Rel is slash-separated and relative to the working directory, or to the
	// root it was found under when that lies elsewhere, so that SARIF locations
	// and fingerprints are stable across checkout dirs.
	Rel string
	// Abs is the on-disk path for diagnostics only.
	Abs  string
	Size int64
	// Truncated is set when the file exceeded the size cap and Content holds
	// only the first MaxFileBytes.
	Truncated bool
	Content   []byte
}

// Skip records a path that was not analyzed and why, so coverage stays honest.
type Skip struct {
	Rel    string
	Reason string
	// Err is set when the path could not be read, and nil when it was left out
	// on purpose (a symlink, a binary).
	Err error
}

// Target is a file the walk selected but has not opened yet.
type Target struct {
	Rel string
	Abs string
	max int64
}

// Options configures a Walker. The zero value, after Walk applies defaults, is
// usable but scans nothing until Roots is set.
type Options struct {
	Roots        []string
	MaxFileBytes int64
	// Exclude holds path globs matched against each entry's slash path
	// relative to its root (e.g. "node_modules", "**/*.min.js"). Matching
	// directories are pruned, which is what keeps vendor trees cheap.
	Exclude []string
	// Select, if set, is consulted with the reported path of each regular
	// file before it is opened. Files it rejects are never read; they are out
	// of scope rather than skipped, so they are not reported as Skips. Opening
	// is the expensive part of a scan on Windows, where antivirus filters
	// inspect every open, so this is the main lever on cold-cache runtime.
	Select func(rel string) bool
}

// defaultExcludes are pruned even when Options.Exclude is empty: these trees
// are large, machine-generated, and never the source of a config-drift finding.
var defaultExcludes = []string{
	".git", ".hg", ".svn", "node_modules", "vendor", ".terraform",
	"dist", "build", "target", ".venv", "venv", "__pycache__",
}

// Result reports what a walk covered.
type Result struct {
	Skipped []Skip
	// FailedRoots counts roots that could not be entered at all.
	FailedRoots int
}

// Walk invokes fn for every selected file under the configured roots. fn is
// called from Walk's own goroutine, serially and in a deterministic order.
// Targets are not opened here: the caller reads them with Target.Read, on as
// many goroutines as it likes, so slow opens do not hold up the traversal.
//
// Walk returns ctx.Err() if cancelled mid-traversal. An unreadable directory
// is recorded as a Skip rather than aborting the walk: a single
// permission-denied path must not blind the whole audit.
func Walk(ctx context.Context, opts Options, fn func(Target) error) (*Result, error) {
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = DefaultMaxFileBytes
	}
	excludes := newMatcher(append(append([]string{}, defaultExcludes...), opts.Exclude...))
	res := &Result{}

	for _, root := range opts.Roots {
		root = filepath.Clean(root)
		prefix := reportPrefix(root, len(opts.Roots) > 1)
		// A root is named by the operator, so a symlink there is followed.
		// Links found below it are not.
		dir, err := followRoot(root)
		if err != nil {
			reason := "read error: " + err.Error()
			if errors.Is(err, fs.ErrNotExist) {
				// Elsewhere a missing file is a race and is ignored. A missing
				// root was asked for by name, so the cause is made opaque to
				// keep it on record.
				err = errors.New(reason)
			}
			res.Skipped = append(res.Skipped, Skip{Rel: filepath.ToSlash(root), Reason: reason, Err: err})
			res.FailedRoots++
			continue
		}
		walkErr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			inRoot := relSlash(dir, p)
			rel := path.Join(prefix, inRoot)
			if err != nil {
				if inRoot == "." {
					res.FailedRoots++
				}
				res.Skipped = append(res.Skipped, Skip{Rel: rel, Reason: "read error: " + err.Error(), Err: err})
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if excludes.match(inRoot) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			// Symlinks are never followed: a link under the scanned tree could
			// point at /etc or a sibling repo and smuggle its contents into
			// this report, or form a traversal cycle. WalkDir does not descend
			// into them, but a symlinked regular file would still be opened, so
			// it is skipped explicitly.
			if d.Type()&fs.ModeSymlink != 0 {
				res.Skipped = append(res.Skipped, Skip{Rel: rel, Reason: "symlink"})
				return nil
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			if inRoot == "." && prefix == "" {
				// The root is itself a file, and "." names no analyzer's input.
				rel = filepath.Base(root)
			}
			if opts.Select != nil && !opts.Select(rel) {
				return nil
			}
			return fn(Target{Rel: rel, Abs: p, max: opts.MaxFileBytes})
		})
		if walkErr != nil {
			return res, walkErr
		}
	}
	return res, nil
}

// followRoot resolves root if it is itself a link (or a Windows junction, which
// is reported as irregular) and returns it unchanged otherwise.
func followRoot(root string) (string, error) {
	info, err := os.Lstat(root)
	if err != nil || info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
		return root, err
	}
	return filepath.EvalSymlinks(root)
}

// reportPrefix returns what to put in front of paths found under root. Paths
// inside the working directory are reported relative to it, because that is how
// SARIF consumers resolve them against the checkout. A root elsewhere has no
// such base: its paths stay relative to the root itself, unless there are
// several roots, where dropping the root would make svc-a/Dockerfile and
// svc-b/Dockerfile the same path and merge their findings.
func reportPrefix(root string, several bool) string {
	rel := root
	if filepath.IsAbs(root) {
		if wd, err := os.Getwd(); err == nil {
			if r, err := filepath.Rel(wd, root); err == nil {
				rel = r
			}
		}
	}
	switch {
	case rel == ".":
		return ""
	case filepath.IsLocal(rel):
		return filepath.ToSlash(rel)
	case several:
		return filepath.ToSlash(root)
	}
	return ""
}

// Read opens the target and returns its bounded content, or the reason it was
// skipped. It is safe to call from any goroutine.
func (t Target) Read() (File, *Skip) {
	fail := func(op string, err error) (File, *Skip) {
		return File{}, &Skip{Rel: t.Rel, Reason: op + ": " + err.Error(), Err: err}
	}
	fh, err := os.Open(t.Abs)
	if err != nil {
		return fail("open", err)
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return fail("stat", err)
	}
	// Re-check regularity on the open handle: the dir entry may be stale, and
	// a device or FIFO would otherwise block the read forever.
	if !st.Mode().IsRegular() {
		return File{}, &Skip{Rel: t.Rel, Reason: "not a regular file"}
	}

	// The head is sniffed before the rest is read so a binary that slipped
	// past Select costs one small read, not max bytes. One extra byte is read
	// past the cap purely to detect truncation.
	limit := t.max + 1
	buf := make([]byte, 0, min(st.Size(), limit)+bytes.MinRead)
	head := buf[:min(int64(sniffBytes), limit, int64(cap(buf)))]
	n, err := io.ReadFull(fh, head)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return fail("read", err)
	}
	if bytes.IndexByte(head[:n], 0) >= 0 {
		return File{}, &Skip{Rel: t.Rel, Reason: "binary"}
	}
	out := bytes.NewBuffer(buf[:n])
	if n == len(head) {
		if _, err := out.ReadFrom(io.LimitReader(fh, limit-int64(n))); err != nil {
			return fail("read", err)
		}
	}
	content := out.Bytes()
	truncated := int64(len(content)) > t.max
	if truncated {
		content = content[:t.max]
	}
	return File{Rel: t.Rel, Abs: t.Abs, Size: st.Size(), Truncated: truncated, Content: content}, nil
}

// relSlash returns p relative to root. p always comes from WalkDir(root), so
// trimming the prefix is enough and avoids filepath.Rel on every entry.
func relSlash(root, p string) string {
	if p == root {
		return "."
	}
	if root != "." {
		p = strings.TrimLeft(strings.TrimPrefix(p, root), string(filepath.Separator))
	}
	return filepath.ToSlash(p)
}

// matcher holds the exclude patterns. Plain names, which is what nearly every
// pattern is, are looked up instead of being globbed against each entry.
type matcher struct {
	names map[string]bool
	globs []string
}

func newMatcher(patterns []string) matcher {
	m := matcher{names: make(map[string]bool, len(patterns))}
	for _, pat := range patterns {
		pat = strings.TrimSuffix(pat, "/")
		if strings.ContainsAny(pat, `*?[\/`) {
			m.globs = append(m.globs, pat)
		} else {
			m.names[pat] = true
		}
	}
	return m
}

// match reports whether rel is excluded. A bare name matches any path
// component (so "node_modules" prunes it at any depth); a pattern containing a
// slash is matched against the full path relative to the root.
func (m matcher) match(rel string) bool {
	if rel == "." {
		return false
	}
	base := path.Base(rel)
	if m.names[base] {
		return true
	}
	for _, pat := range m.globs {
		// "**/" means "at any depth, including the root", which path.Match
		// cannot express on its own; match the remainder against every suffix.
		if rest, ok := strings.CutPrefix(pat, "**/"); ok {
			for sub := rel; ; {
				if ok, _ := path.Match(rest, sub); ok {
					return true
				}
				_, after, more := strings.Cut(sub, "/")
				if !more {
					break
				}
				sub = after
			}
			continue
		}
		name := base
		if strings.Contains(pat, "/") {
			name = rel
		}
		if ok, _ := path.Match(pat, name); ok {
			return true
		}
	}
	return false
}
