// Package linuxpersist audits Linux persistence mechanisms by reading system
// configuration files only: the dynamic-linker preload list, cron tables, and
// systemd unit and timer files. It never inspects other processes' memory or
// environment; its inputs are on-disk configuration an administrator can read
// and reason about.
//
// All reads go through an fs.FS so the collector is unit-testable on any OS
// against a synthetic tree. Platform selection lives in internal/host.
package linuxpersist

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/codext4fn-afk/sentineltriage/internal/engine"
	"github.com/codext4fn-afk/sentineltriage/internal/finding"
)

// maxFileBytes caps any single config read; these files are small, and the cap
// stops a symlinked device or a tampered multi-gigabyte file from stalling the
// collector.
const maxFileBytes = 1 << 20

// Collector audits persistence configuration under its root.
type Collector struct {
	root fs.FS
	// image, if set, is a directory to use as root for the length of a run.
	image string
	// noModes is set when file modes carry no Unix permissions.
	noModes bool
}

// New returns a collector rooted at the live filesystem.
func New() *Collector { return FromFS(os.DirFS("/")) }

// FromImage returns a collector over a Linux filesystem mounted at dir. On
// Windows every file appears world-writable, so the permission checks, which
// would flag all of them, are left out.
func FromImage(dir string) *Collector {
	return &Collector{image: dir, noModes: runtime.GOOS == "windows"}
}

// FromFS builds a collector over an arbitrary filesystem root, used by tests
// and by New.
func FromFS(root fs.FS) *Collector { return &Collector{root: root} }

// Name implements engine.Collector.
func (c *Collector) Name() string { return "host.persistence.linux" }

// Engine implements engine.Collector.
func (c *Collector) Engine() finding.Engine { return finding.EngineHost }

// tempExec flags commands that run from world-writable staging directories, a
// recurring trait of persistence implants.
// The path may follow one of systemd's Exec prefixes, as in ExecStart=-/tmp/x.
var tempExec = regexp.MustCompile(`(^|[\s=:"'@+!|-])(/tmp/|/dev/shm/|/var/tmp/)`)

// redirect matches an output redirection. Logging to /tmp is not running from it.
var redirect = regexp.MustCompile(`\d*&?>{1,2}\|?\s*[^\s;&|<>()]+`)

func runsFromTemp(cmd string) bool {
	return tempExec.MatchString(redirect.ReplaceAllString(cmd, " "))
}

// Run implements engine.Collector. Each probe is independent: a permission
// error on one path is recorded as a coverage gap and the audit proceeds, so a
// non-root run still reports everything it can read.
func (c *Collector) Run(ctx context.Context, sink engine.Sink) error {
	if c.image != "" {
		root, err := os.OpenRoot(c.image)
		if err != nil {
			return err
		}
		defer root.Close()
		c = &Collector{root: imageFS{root}, noModes: c.noModes}
	}
	for _, probe := range []func(context.Context, engine.Sink){
		c.checkPreload,
		c.checkCron,
		c.checkSystemd,
	} {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		probe(ctx, sink)
	}
	return ctx.Err()
}

// checkPreload treats a non-empty /etc/ld.so.preload as high signal: it forces
// a shared object into every dynamically linked process and is a canonical
// userland-rootkit persistence and hooking mechanism.
func (c *Collector) checkPreload(_ context.Context, sink engine.Sink) {
	const file = "etc/ld.so.preload"
	data, _, ok := c.read(sink, file)
	if !ok {
		return
	}
	for _, line := range nonEmptyLines(string(data)) {
		line = finding.Truncate(line, 1024)
		sink.Emit(finding.Finding{
			RuleID:      "host.persistence.ld-preload",
			Title:       "Library injected globally via /etc/ld.so.preload",
			Severity:    finding.SeverityHigh,
			Confidence:  finding.ConfidenceMedium,
			Techniques:  []string{"T1574.006"},
			Location:    finding.Location{Path: "/" + file, Artifact: line},
			Evidence:    map[string]string{"preloaded": line},
			Remediation: "Confirm this library is expected. /etc/ld.so.preload loads a shared object into every process and is frequently used by userland rootkits; an unexplained entry warrants investigation.",
		})
	}
}

// checkCron scans the system crontab and drop-in directory for jobs that
// execute from world-writable staging paths.
func (c *Collector) checkCron(ctx context.Context, sink engine.Sink) {
	paths := append([]string{"etc/crontab"}, c.list(sink, "etc/cron.d")...)
	for _, p := range paths {
		if ctx.Err() != nil {
			return
		}
		data, info, ok := c.read(sink, p)
		if !ok {
			continue
		}
		if c.writable(info) {
			sink.Emit(mkFile("host.persistence.cron-writable",
				"Cron file is writable by non-owners",
				finding.SeverityMedium, finding.ConfidenceHigh, "T1053.003", p,
				"Restrict this cron file to root ownership and 0644 (or stricter); a writable schedule lets any local user run code as its configured user."))
		}
		for i, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if runsFromTemp(line) {
				sink.Emit(mkLine("host.persistence.cron-temp-exec",
					"Cron job executes from a world-writable directory",
					finding.SeverityMedium, finding.ConfidenceMedium, "T1053.003", p, i+1, clip(line),
					"Cron jobs should run vetted binaries from controlled paths; execution from /tmp, /var/tmp, or /dev/shm is a common persistence-staging pattern."))
			}
		}
	}
}

// checkSystemd scans system unit and timer files for staging-path execution
// and weak permissions.
func (c *Collector) checkSystemd(ctx context.Context, sink engine.Sink) {
	for _, p := range c.list(sink, "etc/systemd/system", ".service", ".timer") {
		if ctx.Err() != nil {
			return
		}
		data, info, ok := c.read(sink, p)
		if !ok {
			continue
		}
		isTimer := strings.HasSuffix(p, ".timer")
		technique := "T1543.002"
		if isTimer {
			technique = "T1053.006"
		}
		if c.writable(info) {
			sink.Emit(mkFile("host.persistence.unit-writable",
				"systemd unit file is writable by non-owners",
				finding.SeverityMedium, finding.ConfidenceHigh, technique, p,
				"Restrict the unit file to root ownership and 0644; a writable unit lets a local user alter what runs at boot or on a timer."))
		}
		for _, l := range unitLines(string(data)) {
			if strings.HasPrefix(l.text, "Exec") && runsFromTemp(l.text) {
				sink.Emit(mkLine("host.persistence.unit-temp-exec",
					"systemd unit executes from a world-writable directory",
					finding.SeverityMedium, finding.ConfidenceMedium, technique, p, l.num, clip(l.text),
					"A unit whose ExecStart runs from /tmp, /var/tmp, or /dev/shm is atypical and a known persistence-staging pattern; confirm the unit is legitimate."))
			}
		}
	}
}

// --- fs helpers ---

// read returns the content of a regular file. ok is false when there is nothing
// to inspect; if that is because the file could not be read, the gap is
// recorded. The type is checked before opening, because opening a FIFO planted
// in cron.d would block until the deadline and take the other checks with it.
// It also passes over masked units, which are links to /dev/null.
func (c *Collector) read(sink engine.Sink, name string) (data []byte, info fs.FileInfo, ok bool) {
	info, err := fs.Stat(c.root, name)
	if degraded(sink, name, err) || !info.Mode().IsRegular() {
		return nil, nil, false
	}
	f, err := c.root.Open(name)
	if degraded(sink, name, err) {
		return nil, nil, false
	}
	defer f.Close()
	data, err = io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if degraded(sink, name, err) {
		return nil, nil, false
	}
	if len(data) > maxFileBytes {
		data = data[:maxFileBytes]
		sink.Degrade(engine.Degradation{
			Scope:  "/" + name,
			Reason: engine.ReasonLimit,
			Detail: fmt.Sprintf("only the first %d bytes were analyzed", maxFileBytes),
		})
	}
	return data, info, true
}

// list returns the paths in dir whose names end in one of the suffixes, or all
// of them if none are given, sorted by name. fs.Glob is not used because it
// ignores I/O errors, and an unreadable cron.d is a gap, not an empty one.
func (c *Collector) list(sink engine.Sink, dir string, suffixes ...string) []string {
	entries, err := fs.ReadDir(c.root, dir)
	degraded(sink, dir, err)
	var out []string
	for _, e := range entries {
		if len(suffixes) == 0 || slices.Contains(suffixes, path.Ext(e.Name())) {
			out = append(out, path.Join(dir, e.Name()))
		}
	}
	return out
}

// degraded converts a read error into a coverage record. A missing file is
// normal (the mechanism is simply not configured) and is neither a finding nor
// a gap. Returns true when the caller should stop processing this path.
func degraded(sink engine.Sink, path string, err error) bool {
	if err == nil {
		return false
	}
	if d, ok := engine.DegradationFor("/"+path, err); ok {
		sink.Degrade(d)
	}
	return true
}

// writable reports whether anyone besides the owner can modify the file.
func (c *Collector) writable(info fs.FileInfo) bool {
	return !c.noModes && info.Mode().Perm()&0o022 != 0
}

type unitLine struct {
	num  int // 1-based, of the first physical line
	text string
}

// unitLines splits a unit file into logical lines: a trailing backslash joins
// the next line, and comments in between are dropped, as systemd does.
func unitLines(s string) []unitLine {
	var out []unitLine
	open := false
	for i, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" && !open || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		l, more := strings.CutSuffix(l, "\\")
		if open {
			out[len(out)-1].text += " " + l
		} else {
			out = append(out, unitLine{i + 1, l})
		}
		open = more
	}
	return out
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func clip(s string) string {
	const max = 160
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return finding.Truncate(s, max) + "…"
	}
	return s
}

func mkFile(rule, title string, sev finding.Severity, conf finding.Confidence, tech, path, fix string) finding.Finding {
	return finding.Finding{
		RuleID: rule, Title: title, Severity: sev, Confidence: conf,
		Techniques: []string{tech}, Location: finding.Location{Path: "/" + path},
		Remediation: fix,
	}
}

func mkLine(rule, title string, sev finding.Severity, conf finding.Confidence, tech, path string, line int, evidence, fix string) finding.Finding {
	f := mkFile(rule, title, sev, conf, tech, path, fix)
	f.Location.StartLine = line
	f.Evidence = map[string]string{"command": evidence}
	return f
}
