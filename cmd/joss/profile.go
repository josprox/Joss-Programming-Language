package main

import (
	"os"
	"strings"

	"github.com/jossecurity/joss/pkg/ir"
)

type cliProfileOptions struct {
	enabled    bool
	outputPath string
	compiler   bool
}

func parseProfileFlags(args []string) (cliProfileOptions, []string) {
	var opts cliProfileOptions
	filtered := make([]string, 0, len(args))
	for _, arg := range args {
		switch {
		case arg == "--profile":
			opts.enabled = true
		case strings.HasPrefix(arg, "--profile="):
			opts.enabled = true
			opts.outputPath = strings.TrimPrefix(arg, "--profile=")
		case arg == "--profile-compiler":
			opts.compiler = true
		default:
			filtered = append(filtered, arg)
		}
	}
	return opts, filtered
}

func profileEnabledFromEnv() bool {
	return os.Getenv("JOSS_PROFILE") == "1"
}

func compilerProfileEnabled(flag bool) bool {
	return flag || os.Getenv("JOSS_PROFILE_COMPILER") == "1"
}

func applyProfileEnv(base []string, prof cliProfileOptions) []string {
	if !prof.enabled && !prof.compiler {
		return base
	}
	env := make([]string, 0, len(base)+3)
	for _, item := range base {
		key, _, _ := strings.Cut(item, "=")
		if prof.enabled && strings.EqualFold(key, "JOSS_PROFILE") {
			continue
		}
		if prof.enabled && prof.outputPath != "" && strings.EqualFold(key, "JOSS_PROFILE_OUT") {
			continue
		}
		if prof.compiler && strings.EqualFold(key, "JOSS_PROFILE_COMPILER") {
			continue
		}
		env = append(env, item)
	}
	if prof.enabled {
		env = append(env, "JOSS_PROFILE=1")
		if prof.outputPath != "" {
			env = append(env, "JOSS_PROFILE_OUT="+prof.outputPath)
		}
	}
	if prof.compiler {
		env = append(env, "JOSS_PROFILE_COMPILER=1")
	}
	return env
}

func applyProcessProfileEnv(prof cliProfileOptions) {
	if prof.enabled {
		_ = os.Setenv("JOSS_PROFILE", "1")
		if prof.outputPath != "" {
			_ = os.Setenv("JOSS_PROFILE_OUT", prof.outputPath)
		}
	}
	if prof.compiler {
		_ = os.Setenv("JOSS_PROFILE_COMPILER", "1")
	}
}

func newCLIProfiler(enabled bool) *ir.CompilerProfiler {
	if !enabled {
		return nil
	}
	return ir.NewCompilerProfiler()
}
