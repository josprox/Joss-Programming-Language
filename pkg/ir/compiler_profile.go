package ir

import (
	"fmt"
	"io"
	"runtime"
	"sync"
	"time"
)

// CompilerStageRecord captures wall-clock duration, Go heap allocation delta,
// and an optional work-unit count for one compiler pipeline stage.
type CompilerStageRecord struct {
	Stage      string
	DurationMs float64
	AllocBytes uint64
	Count      int64
	Unit       string
}

// CompilerProfiler collects opt-in per-stage metrics during compilation.
// A nil *CompilerProfiler is a zero-cost no-op and never invokes runtime.ReadMemStats.
type CompilerProfiler struct {
	mu     sync.Mutex
	stages []CompilerStageRecord
}

// NewCompilerProfiler returns an active stage profiler instance.
func NewCompilerProfiler() *CompilerProfiler {
	return &CompilerProfiler{}
}

// StageToken represents an in-flight timed compiler stage.
type StageToken struct {
	p          *CompilerProfiler
	stage      string
	startTime  time.Time
	startAlloc uint64
}

// Start begins measuring stage. When p is nil, it performs no work.
func (p *CompilerProfiler) Start(stage string) StageToken {
	if p == nil {
		return StageToken{}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return StageToken{
		p:          p,
		stage:      stage,
		startTime:  time.Now(),
		startAlloc: ms.TotalAlloc,
	}
}

// Stop completes the stage measurement and records the elapsed time and delta allocations.
func (t StageToken) Stop(count int64, unit string) {
	if t.p == nil {
		return
	}
	elapsed := float64(time.Since(t.startTime).Microseconds()) / 1000.0
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	var delta uint64
	if ms.TotalAlloc >= t.startAlloc {
		delta = ms.TotalAlloc - t.startAlloc
	}
	t.p.mu.Lock()
	t.p.stages = append(t.p.stages, CompilerStageRecord{
		Stage:      t.stage,
		DurationMs: elapsed,
		AllocBytes: delta,
		Count:      count,
		Unit:       unit,
	})
	t.p.mu.Unlock()
}

// Records returns a snapshot of recorded compiler stage metrics.
func (p *CompilerProfiler) Records() []CompilerStageRecord {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]CompilerStageRecord(nil), p.stages...)
}

// WriteSummary formats the recorded compiler stages as a concise summary table.
func (p *CompilerProfiler) WriteSummary(w io.Writer) {
	if p == nil || w == nil {
		return
	}
	stages := p.Records()
	if len(stages) == 0 {
		return
	}
	var totalMs float64
	var totalAlloc uint64
	fmt.Fprintln(w, "[joss compiler profile]")
	for _, s := range stages {
		totalMs += s.DurationMs
		totalAlloc += s.AllocBytes
		if s.Unit != "" {
			fmt.Fprintf(w, "  %-14s %8.2f ms  %10d B  (%d %s)\n", s.Stage, s.DurationMs, s.AllocBytes, s.Count, s.Unit)
		} else {
			fmt.Fprintf(w, "  %-14s %8.2f ms  %10d B\n", s.Stage, s.DurationMs, s.AllocBytes)
		}
	}
	fmt.Fprintf(w, "  %-14s %8.2f ms  %10d B\n", "total", totalMs, totalAlloc)
}

// CountInstructions returns the total number of IR instructions across all functions,
// including nested try/catch regions.
func CountInstructions(prog *Program) int64 {
	if prog == nil {
		return 0
	}
	var total int64
	var countBlocks func([]*BasicBlock)
	countBlocks = func(blocks []*BasicBlock) {
		for _, blk := range blocks {
			if blk == nil {
				continue
			}
			total += int64(len(blk.Instructions))
			for _, inst := range blk.Instructions {
				if tc, ok := inst.(*TryCatchInst); ok {
					countBlocks(tc.TryBlocks)
					countBlocks(tc.CatchBlocks)
				}
			}
			if blk.Terminator != nil {
				total++
			}
		}
	}
	for _, fn := range prog.Functions {
		if fn != nil {
			countBlocks(fn.Blocks)
		}
	}
	return total
}
