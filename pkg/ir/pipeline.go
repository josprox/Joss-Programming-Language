package ir

import (
	"fmt"

	"github.com/jossecurity/joss/pkg/analyzer"
)

// PipelineError identifies the stage that rejected a PreparedProgram while
// producing backend-ready IR.
type PipelineError struct {
	Stage string
	Err   error
}

func (e *PipelineError) Error() string {
	return fmt.Sprintf("native pipeline %s: %v", e.Stage, e.Err)
}

func (e *PipelineError) Unwrap() error { return e.Err }

type PipelineOptions struct {
	runtimeRoots                   []string
	EncryptedEnvironment           []byte
	DisableComplexityOptimizations bool
	DisableAutoDP                  bool
	EnableProfile                  bool
	CompilerProfiler               *CompilerProfiler
}

// LowerAndVerifyWithOptions invokes LowerAndVerify with explicit PipelineOptions.
func LowerAndVerifyWithOptions(prepared *analyzer.PreparedProgram, name string, reachability *analyzer.ReachabilityGraph, options PipelineOptions) (*Program, error) {
	return LowerAndVerify(prepared, name, reachability, options)
}

// LowerAndVerify is the canonical PreparedProgram-to-IR pipeline used by
// execution modes and native builds. It applies the same lowering and verifier
// before a caller chooses an execution sink (memory or executable file).
func LowerAndVerify(prepared *analyzer.PreparedProgram, name string, reachability *analyzer.ReachabilityGraph, options ...PipelineOptions) (*Program, error) {
	if prepared == nil {
		return nil, &PipelineError{Stage: "input", Err: fmt.Errorf("PreparedProgram es nil")}
	}

	lowerer := NewLowerer(prepared, reachability)
	if len(options) != 0 {
		lowerer.runtimeRoots = options[0].runtimeRoots
		lowerer.disableComplexityOptimizations = options[0].DisableComplexityOptimizations
		lowerer.disableAutoDP = options[0].DisableAutoDP
		lowerer.encryptedEnvironment = options[0].EncryptedEnvironment
		lowerer.enableProfile = options[0].EnableProfile
		lowerer.compilerProfiler = options[0].CompilerProfiler
	}
	program, err := lowerer.LowerProgram(name)
	if err != nil {
		if _, staged := err.(*PipelineError); staged {
			return nil, err
		}
		return nil, &PipelineError{Stage: "lowering", Err: err}
	}

	return program, nil
}

// Keep all callers, including direct users of LowerProgram and
// OptimizeProgram, on the same verification path.
func verifyAndOptimize(program *Program, optimize, complexity bool) error {
	return verifyAndOptimizeWithOptions(program, optimize, complexity, false, nil, false)
}

func verifyAndOptimizeWithOptions(program *Program, optimize, complexity, enableProfile bool, profiler *CompilerProfiler, slowArrayGCPoll bool) error {
	verifier := NewVerifier()
	if optimize {
		// Forwarding and dead code elimination can otherwise erase an
		// invalid use before it can be diagnosed.
		if err := verifier.Verify(program); err != nil {
			return &PipelineError{Stage: "pre-optimization verification", Err: err}
		}
		var extraRoots []string
		if enableProfile {
			extraRoots = profilerRuntimeSymbols
		}
		optTok := profiler.Start("opt")
		err := optimizeProgramWithOptions(program, complexity, extraRoots, false, slowArrayGCPoll)
		optTok.Stop(CountInstructions(program), "insts")
		if err != nil {
			return &PipelineError{Stage: "post-optimization verification", Err: err}
		}
		if err := LowerPhisOutOfSSA(program); err != nil {
			return &PipelineError{Stage: "phi lowering", Err: err}
		}
		if enableProfile {
			if err := InstrumentProfiler(program); err != nil {
				return &PipelineError{Stage: "profiler instrumentation", Err: err}
			}
		}
		verifyTok := profiler.Start("verify")
		verifyErr := verifier.Verify(program)
		verifyTok.Stop(int64(len(program.Functions)), "funcs")
		if verifyErr != nil {
			return &PipelineError{Stage: "post-optimization verification", Err: verifyErr}
		}
		program.Verified = true
		return nil
	}
	if enableProfile {
		if err := verifier.Verify(program); err != nil {
			return &PipelineError{Stage: "verification", Err: err}
		}
		if err := InstrumentProfiler(program); err != nil {
			return &PipelineError{Stage: "profiler instrumentation", Err: err}
		}
	}
	verifyTok := profiler.Start("verify")
	err := verifier.Verify(program)
	verifyTok.Stop(int64(len(program.Functions)), "funcs")
	if err != nil {
		return &PipelineError{Stage: "verification", Err: err}
	}
	program.Verified = true
	return nil
}
