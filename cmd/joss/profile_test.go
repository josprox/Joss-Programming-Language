package main

import (
	"strings"
	"testing"

	semanticanalyzer "github.com/jossecurity/joss/pkg/analyzer"
)

func TestParseProfileFlagsAndEnv(t *testing.T) {
	opts, rest := parseProfileFlags([]string{"main.joss", "--profile=/tmp/out.json", "--profile-compiler", "--port=9000"})
	if !opts.enabled || opts.outputPath != "/tmp/out.json" || !opts.compiler {
		t.Fatalf("unexpected profile opts: %+v", opts)
	}
	if got := strings.Join(rest, " "); got != "main.joss --port=9000" {
		t.Fatalf("unexpected remaining args: %q", got)
	}

	env := applyProfileEnv([]string{"FOO=bar", "JOSS_PROFILE=0", "JOSS_PROFILE_OUT=old.json"}, opts)
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "JOSS_PROFILE=0") || strings.Contains(joined, "old.json") {
		t.Fatalf("old profile env entries were not replaced:\n%s", joined)
	}
	for _, want := range []string{"FOO=bar", "JOSS_PROFILE=1", "JOSS_PROFILE_OUT=/tmp/out.json", "JOSS_PROFILE_COMPILER=1"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in env:\n%s", want, joined)
		}
	}

	plain, rest2 := parseProfileFlags([]string{"--profile", "script.joss"})
	if !plain.enabled || plain.outputPath != "" || plain.compiler {
		t.Fatalf("unexpected plain --profile opts: %+v", plain)
	}
	if strings.Join(rest2, " ") != "script.joss" {
		t.Fatalf("unexpected rest2: %v", rest2)
	}
}

func TestNativeJITCacheKeySeparatesProfiledAndUnprofiled(t *testing.T) {
	prepared := &semanticanalyzer.PreparedProgram{}
	t.Setenv("JOSS_PROFILE", "")
	unprofiled := computeNativeJITCacheKey("main.joss", prepared, false, nil)
	t.Setenv("JOSS_PROFILE", "1")
	profiled := computeNativeJITCacheKey("main.joss", prepared, false, nil)
	if unprofiled == profiled {
		t.Fatalf("profiled and unprofiled JIT cache keys collided: %s", profiled)
	}
}
