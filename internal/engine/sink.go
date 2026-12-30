package engine

import (
	"container/heap"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/codext4fn-afk/sentineltriage/internal/finding"
)

// maxRejectSamples bounds how many validation errors are retained per
// collector; a buggy collector can otherwise emit millions.
const maxRejectSamples = 5

// unitSink buffers one collector's output until the boundary seals it.
//
// Buffering per collector, rather than streaming into a shared channel, means
// an abandoned collector goroutine can never send on a closed channel or block
// the aggregator: after seal, emissions are counted and discarded.
type unitSink struct {
	name    string
	engine  finding.Engine
	maxF    int
	maxD    int
	mu      sync.Mutex
	sealed  bool
	out     batch
	samples []string
}

func newUnitSink(c Collector, maxFindings, maxDegradations int) *unitSink {
	return &unitSink{
		name:   c.Name(),
		engine: c.Engine(),
		maxF:   maxFindings,
		maxD:   maxDegradations,
	}
}

// Emit implements Sink. The finding is deep-copied before validation: the
// collector retains its slices and maps and may reuse them, which would
// otherwise race with reporters reading the same backing arrays.
func (s *unitSink) Emit(f finding.Finding) {
	f.Techniques = slices.Clone(f.Techniques)
	f.Evidence = maps.Clone(f.Evidence)
	// Identity is stamped by the engine so one collector cannot attribute
	// findings to another.
	f.Collector, f.Engine = s.name, s.engine
	if f.Fingerprint == "" {
		f.Fingerprint = f.DefaultFingerprint()
	}
	verr := f.Validate()

	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.sealed:
		return
	case verr != nil:
		s.out.report.RejectedFindings++
		if len(s.samples) < maxRejectSamples {
			s.samples = append(s.samples, f.RuleID+": "+verr.Error())
		}
		return
	case len(s.out.findings) < s.maxF:
		s.out.findings = append(s.out.findings, f)
		return
	}
	// At the cap the lowest-ranked finding makes way. Keeping the first ones to
	// arrive instead would let a flood of minor findings push out a critical
	// one, and would leave the outcome to goroutine scheduling.
	h := (*worstFirst)(&s.out.findings)
	if s.out.report.DroppedFindings == 0 {
		heap.Init(h)
	}
	s.out.report.DroppedFindings++
	if finding.Compare(&f, &(*h)[0]) < 0 {
		(*h)[0] = f
		heap.Fix(h, 0)
	}
}

// worstFirst is a heap of findings with the lowest-ranked one at the root.
type worstFirst []finding.Finding

func (h worstFirst) Len() int           { return len(h) }
func (h worstFirst) Less(i, j int) bool { return finding.Compare(&h[i], &h[j]) > 0 }
func (h worstFirst) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *worstFirst) Push(x any)        { *h = append(*h, x.(finding.Finding)) }
func (h *worstFirst) Pop() any {
	last := len(*h) - 1
	f := (*h)[last]
	*h = (*h)[:last]
	return f
}

// Degrade implements Sink.
func (s *unitSink) Degrade(d Degradation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sealed {
		return
	}
	if len(s.out.report.Degradations) >= s.maxD {
		s.out.report.DroppedDegradations++
		return
	}
	s.out.report.Degradations = append(s.out.report.Degradations, d)
}

// seal transfers ownership of the buffered output to the caller. Any later
// Emit or Degrade from a straggling goroutine is discarded.
func (s *unitSink) seal() (batch, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sealed = true
	b, samples := s.out, s.samples
	s.out, s.samples = batch{}, nil
	b.report.Findings = len(b.findings)
	if n := b.report.DroppedFindings; n > 0 {
		b.report.Degradations = append(b.report.Degradations, Degradation{
			Scope:  s.name,
			Reason: ReasonLimit,
			Detail: fmt.Sprintf("%d lowest-ranked findings dropped at the limit of %d", n, s.maxF),
		})
	}
	return b, samples
}
