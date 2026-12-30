package audit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"

	"github.com/codext4fn-afk/sentineltriage/internal/audit/drift"
	"github.com/codext4fn-afk/sentineltriage/internal/audit/headers"
	"github.com/codext4fn-afk/sentineltriage/internal/audit/walker"
	"github.com/codext4fn-afk/sentineltriage/internal/engine"
	"github.com/codext4fn-afk/sentineltriage/internal/finding"
)

// Collector walks the configured roots and runs every analyzer over each
// selected file. Reading and analysis are parallelized across a worker pool so the
// audit stays within the run's time budget on large trees; the engine's own
// cancellation propagates through ctx into both the walk and the workers.
type Collector struct {
	opts      walker.Options
	analyzers []Analyzer
	workers   int
}

// Config parameterizes the audit collector.
type Config struct {
	Roots        []string
	MaxFileBytes int64
	Exclude      []string
	Workers      int
	Analyzers    []Analyzer
}

// DefaultAnalyzers is the analyzer set compiled into the standard build.
func DefaultAnalyzers() []Analyzer {
	return []Analyzer{drift.Dockerfile{}, drift.Kubernetes{}, headers.Analyzer{}}
}

// New builds an audit collector. With no analyzers supplied it uses
// DefaultAnalyzers.
func New(cfg Config) *Collector {
	a := cfg.Analyzers
	if a == nil {
		a = DefaultAnalyzers()
	}
	w := cfg.Workers
	if w <= 0 {
		w = runtime.GOMAXPROCS(0)
	}
	return &Collector{
		opts: walker.Options{
			Roots:        cfg.Roots,
			MaxFileBytes: cfg.MaxFileBytes,
			Exclude:      cfg.Exclude,
			Select: func(rel string) bool {
				for _, an := range a {
					if an.Applies(rel) {
						return true
					}
				}
				return false
			},
		},
		analyzers: a,
		workers:   w,
	}
}

// Name implements engine.Collector.
func (c *Collector) Name() string { return "audit.files" }

// Engine implements engine.Collector.
func (c *Collector) Engine() finding.Engine { return finding.EngineAudit }

// Run implements engine.Collector. The walk only lists files; the workers open
// them, since on a cold cache or behind an antivirus filter the open costs more
// than the analysis.
func (c *Collector) Run(ctx context.Context, sink engine.Sink) error {
	jobs := make(chan walker.Target, 4*c.workers)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		gaps []engine.Degradation
	)
	for range c.workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if g := c.process(t, sink); len(g) > 0 {
					mu.Lock()
					gaps = append(gaps, g...)
					mu.Unlock()
				}
			}
		}()
	}

	res, walkErr := walker.Walk(ctx, c.opts, func(t walker.Target) error {
		// Honor cancellation at the feed point so a cancelled run does not
		// keep enqueuing work the workers would process after the deadline.
		select {
		case jobs <- t:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	close(jobs)
	wg.Wait()

	for _, s := range res.Skipped {
		gaps = append(gaps, skipGap(s)...)
	}
	// Workers finish in any order, and the sink keeps only the first gaps.
	slices.SortFunc(gaps, func(a, b engine.Degradation) int {
		return cmp.Or(cmp.Compare(a.Scope, b.Scope), cmp.Compare(a.Detail, b.Detail))
	})
	for _, g := range gaps {
		sink.Degrade(g)
	}
	if walkErr == nil && res.FailedRoots > 0 && res.FailedRoots == len(c.opts.Roots) {
		return errors.New("no audit path could be read")
	}
	return walkErr
}

// process reads and analyzes one file and returns what could not be observed.
func (c *Collector) process(t walker.Target, sink engine.Sink) []engine.Degradation {
	f, skip := t.Read()
	if skip != nil {
		return skipGap(*skip)
	}
	var gaps []engine.Degradation
	if f.Truncated {
		gaps = append(gaps, engine.Degradation{
			Scope:  f.Rel,
			Reason: engine.ReasonLimit,
			Detail: fmt.Sprintf("only the first %d of %d bytes were analyzed", len(f.Content), f.Size),
		})
	}
	for _, a := range c.analyzers {
		if a.Applies(f.Rel) {
			if err := analyze(a, f, sink); err != nil {
				gaps = append(gaps, engine.Degradation{Scope: f.Rel, Reason: engine.ReasonError, Detail: err.Error()})
			}
		}
	}
	return gaps
}

// analyze contains a panicking analyzer. The engine's recover only covers the
// goroutine that called Run, so a panic on a worker would take down the whole
// process; here it costs one file, which is reported as a gap.
func analyze(a Analyzer, f walker.File, sink engine.Sink) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("analyzer %s panicked: %v", a.Name(), r)
		}
	}()
	a.Analyze(f, sink.Emit)
	return nil
}

// skipGap converts a skipped path into a coverage gap. Deliberate exclusions
// (binary, symlink) are not gaps; only read failures are reported, so absence
// of findings stays meaningful.
func skipGap(s walker.Skip) []engine.Degradation {
	if d, ok := engine.DegradationFor(s.Rel, s.Err); ok {
		d.Detail = s.Reason
		return []engine.Degradation{d}
	}
	return nil
}
