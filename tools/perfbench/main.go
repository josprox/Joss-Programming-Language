// Command perfbench compares standalone binaries. Run from the repository root.
// The external compilers are laboratory controls, never part of a Joss build.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type sample struct {
	Round, Seed                    int
	Language                       string
	Scalar, Indexed                int64
	ScalarMS, IndexedMS, ProcessMS float64
	RSSAfterBytes                  int64 `json:",omitempty"`
	PeakRSSBytes                   int64 `json:",omitempty"`
}

// ratio records median(Joss) / median(Control); values > 1.0 mean Joss is slower or larger.
type ratio struct {
	Control                       string
	ScalarMSRatio, IndexedMSRatio float64
	ProcessMSRatio                float64
	PeakRSSRatio                  float64 `json:",omitempty"`
}

type build struct {
	Language, Compiler, SHA256 string
	Command                    []string
	MS                         float64
	Bytes                      int64
}

type report struct {
	Timestamp, Commit, Status, SeedSHA, Host, Machine, Cache string
	BuildEnvironment                                         string
	Inputs                                                   map[string]string
	Warmups, Rounds, Iterations                              int
	Builds                                                   []build
	Samples                                                  []sample
	Ratios                                                   []ratio `json:",omitempty"`
	Comparisons                                              []comparison
}

type runner struct {
	dir string
	report
}

func main() {
	ref := flag.String("reference", "", "optional second Joss CLI to compare")
	gate := flag.Bool("gate", false, "fail on regressions against -reference after writing report.json")
	n := flag.Int("n", 3000000, "iterations per loop")
	flag.Parse()
	if err := run(*ref, *n, *gate); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func digest(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func command(dir string, env []string, args ...string) ([]byte, time.Duration, error) {
	out, elapsed, _, err := commandWithUsage(dir, env, args...)
	return out, elapsed, err
}

func commandWithUsage(dir string, env []string, args ...string) ([]byte, time.Duration, int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	start := time.Now()
	out, err := cmd.Output()
	elapsed := time.Since(start)
	if err != nil || (env != nil && stderr.Len() != 0) {
		return nil, 0, 0, fmt.Errorf("%v failed (%v): %s %s", args, err, stderr.String(), out)
	}
	return out, elapsed, peakRSSBytes(cmd.ProcessState), nil
}

func info(args ...string) (string, error) {
	out, _, err := command("", nil, args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func machine() (string, error) {
	switch runtime.GOOS {
	case "windows":
		return info("powershell.exe", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name; (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory; [Environment]::OSVersion.VersionString")
	case "darwin":
		return info("sysctl", "machdep.cpu.brand_string", "hw.memsize", "kern.osrelease")
	case "linux":
		cpu, err := info("lscpu")
		if err != nil {
			return "", err
		}
		mem, err := os.ReadFile("/proc/meminfo")
		if err != nil {
			return "", err
		}
		return cpu + "\n" + strings.SplitN(string(mem), "\n", 2)[0], nil
	}
	return "", errors.New("unsupported host for benchmarking")
}

func (r *runner) executable(name string) string {
	path := filepath.Join(r.dir, name)
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	return path
}

func (r *runner) compile(dir, name, version string, args ...string) error {
	path := r.executable(name)
	_, elapsed, err := command(dir, nil, args...)
	if err != nil {
		return err
	}
	file, err := os.Stat(path)
	if err != nil {
		return err
	}
	hash, err := digest(path)
	if err != nil {
		return err
	}
	r.Builds = append(r.Builds, build{name, version, hash, args, elapsed.Seconds() * 1000, file.Size()})
	return nil
}

func expected(seed, n int) (int64, int64) {
	x := int64(seed)
	for i := range n {
		x = (48271*x + int64(i)) % 2147483647
	}
	first := x
	var a [4096]int64
	for i := range a {
		a[i] = int64(i)
	}
	for i := range n {
		j := x % 4096
		x = (x + a[j] + int64(i)) % 2147483647
		a[j] = x
	}
	return first, x
}

func parse(out []byte, s sample, joss bool) (sample, error) {
	fields := strings.Fields(string(out))
	count := 4
	if joss {
		count++
	}
	if len(fields) != count || fields[0] != strconv.FormatInt(s.Scalar, 10) || fields[1] != strconv.FormatInt(s.Indexed, 10) {
		return s, fmt.Errorf("expected results %d %d and %d metrics, got %q", s.Scalar, s.Indexed, count-2, out)
	}
	for i, dst := range []*float64{&s.ScalarMS, &s.IndexedMS} {
		value, err := strconv.ParseFloat(fields[i+2], 64)
		if err != nil || value <= 0 || math.IsInf(value, 0) || math.IsNaN(value) {
			return s, fmt.Errorf("invalid time %q", fields[i+2])
		}
		*dst = value * 1000
	}
	if joss {
		rss, err := strconv.ParseInt(fields[4], 10, 64)
		if err != nil || rss <= 0 {
			return s, fmt.Errorf("invalid RSS %q", fields[4])
		}
		s.RSSAfterBytes = rss
	}
	return s, nil
}

func median(values []float64) float64 {
	sorted := slices.Sorted(slices.Values(values))
	return (sorted[(len(sorted)-1)/2] + sorted[len(sorted)/2]) / 2
}

func distribution(values []float64) (float64, float64) {
	m := median(values)
	dev := make([]float64, len(values))
	for i, v := range values {
		dev[i] = math.Abs(v - m)
	}
	return m, median(dev)
}

func stats(values []float64) string {
	m, mad := distribution(values)
	return fmt.Sprintf("%.3f (MAD %.3f)", m, mad)
}

func safeRatio(num, den []float64) float64 {
	if len(num) == 0 || len(den) == 0 {
		return 0
	}
	d := median(den)
	if d <= 0 {
		return 0
	}
	return median(num) / d
}

func computeRatios(samples []sample, controls []string) []ratio {
	type series struct {
		scalar, indexed, process, peakRSS []float64
	}
	byLang := map[string]*series{}
	for _, s := range samples {
		if s.Round < 1 {
			continue
		}
		ser := byLang[s.Language]
		if ser == nil {
			ser = &series{}
			byLang[s.Language] = ser
		}
		ser.scalar = append(ser.scalar, s.ScalarMS)
		ser.indexed = append(ser.indexed, s.IndexedMS)
		ser.process = append(ser.process, s.ProcessMS)
		if s.PeakRSSBytes > 0 {
			ser.peakRSS = append(ser.peakRSS, float64(s.PeakRSSBytes))
		}
	}
	joss := byLang["Joss"]
	if joss == nil || len(joss.scalar) == 0 {
		return nil
	}
	var ratios []ratio
	for _, control := range controls {
		ctrl := byLang[control]
		if ctrl == nil || len(ctrl.scalar) == 0 {
			continue
		}
		r := ratio{
			Control:        control,
			ScalarMSRatio:  safeRatio(joss.scalar, ctrl.scalar),
			IndexedMSRatio: safeRatio(joss.indexed, ctrl.indexed),
			ProcessMSRatio: safeRatio(joss.process, ctrl.process),
		}
		if len(joss.peakRSS) == len(joss.scalar) && len(ctrl.peakRSS) == len(ctrl.scalar) {
			r.PeakRSSRatio = safeRatio(joss.peakRSS, ctrl.peakRSS)
		}
		ratios = append(ratios, r)
	}
	return ratios
}

func (r *runner) summary(names []string) {
	for _, name := range names {
		var a, b, p []float64
		var rssAfter, peakRSS int64
		for _, s := range r.Samples {
			if s.Round < 1 || s.Language != name {
				continue
			}
			a = append(a, s.ScalarMS)
			b = append(b, s.IndexedMS)
			p = append(p, s.ProcessMS)
			rssAfter = max(rssAfter, s.RSSAfterBytes)
			peakRSS = max(peakRSS, s.PeakRSSBytes)
		}
		fmt.Printf("%s ms scalar %s indexed %s process %s", name, stats(a), stats(b), stats(p))
		if rssAfter > 0 {
			fmt.Printf(" max RSS after %d B", rssAfter)
		}
		if peakRSS > 0 {
			fmt.Printf(" peak RSS %d B", peakRSS)
		}
		fmt.Println()
	}
	for _, rt := range r.Ratios {
		fmt.Printf("ratio Joss/%s: ScalarMS %.3fx IndexedMS %.3fx ProcessMS %.3fx", rt.Control, rt.ScalarMSRatio, rt.IndexedMSRatio, rt.ProcessMSRatio)
		if rt.PeakRSSRatio > 0 {
			fmt.Printf(" PeakRSS %.3fx", rt.PeakRSSRatio)
		}
		fmt.Println()
	}
}

func run(ref string, n int, gate bool) error {
	if gate && ref == "" {
		return errors.New("-gate requires -reference")
	}
	if n < 100000 || n > 100000000 {
		return errors.New("n must be between 100000 and 100000000")
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	base := filepath.Join(root, "build", "perf")
	if err = os.MkdirAll(base, 0755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(base, "_compute-")
	if err != nil {
		return err
	}
	fmt.Println(dir)
	r := runner{dir: dir, report: report{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Host:      runtime.GOOS + "/" + runtime.GOARCH,
		Cache:     "existing Go and OS caches, new processes, single worker",
		Warmups:   3, Rounds: 10, Iterations: n, Inputs: map[string]string{},
	}}
	if r.Commit, err = info("git", "rev-parse", "HEAD"); err != nil {
		return err
	}
	if r.Status, err = info("git", "status", "--porcelain", "--untracked-files=all"); err != nil {
		return err
	}
	if r.Machine, err = machine(); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"go", "run", "./tools/backendseed", "--check"},
		{"go", "run", "./tools/nativeinventory", "--check"},
		{"go", "test", "-count=1", "./tests/architecture", "-run", "^TestArchitecture_OnlyOSKernelExterns$"},
	} {
		if _, err = info(args...); err != nil {
			return err
		}
	}
	var manifest struct {
		Source string `json:"source_sha256"`
	}
	data, err := os.ReadFile("std/compiler/native/images/manifest.json")
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, &manifest); err != nil || len(manifest.Source) != 64 {
		return errors.New("missing backend seed SHA")
	}
	r.SeedSHA = manifest.Source
	for _, ext := range []string{"go", "rs", "c", "joss"} {
		file := "compute." + ext
		data, err := os.ReadFile(filepath.Join("tools", "perfbench", "testdata", file))
		if err != nil {
			return err
		}
		r.Inputs[file] = fmt.Sprintf("%x", sha256.Sum256(data))
		if err = os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
			return err
		}
	}
	goVersion, err := info("go", "version")
	if err != nil {
		return err
	}
	if r.BuildEnvironment, err = info("go", "env", "-json", "CGO_ENABLED", "GOARCH", "GOOS", "GOAMD64", "GOARM64", "GOFLAGS"); err != nil {
		return err
	}
	cli := r.executable("CLI")
	if err = r.compile(root, "CLI", goVersion, "go", "build", "-trimpath", "-o", cli, "./cmd/joss"); err != nil {
		return err
	}
	clis := map[string]string{"Joss": cli}
	names := []string{"Joss", "Go", "Rust", "C"}
	if ref != "" {
		ref, err = filepath.Abs(ref)
		if err != nil {
			return err
		}
		clis["Reference"] = ref
		names = append(names, "Reference")
	}
	bins := map[string]string{}
	for _, name := range names {
		var version string
		var args []string
		bins[name] = r.executable(name)
		switch name {
		case "Go":
			version = goVersion
			args = []string{"go", "build", "-trimpath", "-o", bins[name], "compute.go"}
		case "Rust":
			version, err = info("rustc", "-vV")
			args = []string{"rustc", "-O", "compute.rs", "-o", bins[name]}
		case "C":
			version, err = info("gcc", "--version")
			args = []string{"gcc", "-O3", "compute.c", "-o", bins[name]}
		default:
			version, err = digest(clis[name])
			args = []string{clis[name], "build", "compute.joss", "-o", bins[name]}
		}
		if err != nil {
			return err
		}
		err = r.compile(dir, name, version, args...)
		if err != nil {
			return err
		}
	}
	env := []string{"BENCH_N=" + strconv.Itoa(n), "BENCH_SEED=101", "BENCH_TIMED=0", "GOMAXPROCS=1"}
	a, b := expected(101, n)
	for name, path := range clis {
		jit, _, err := command(dir, env, path, "run", "compute.joss")
		if err != nil {
			return err
		}
		aot, _, err := command(dir, env, bins[name])
		if err != nil {
			return err
		}
		if !bytes.Equal(jit, aot) || !slices.Equal(strings.Fields(string(aot)), []string{fmt.Sprint(a), fmt.Sprint(b)}) {
			return fmt.Errorf("%s JIT/AOT mismatch %q %q", name, jit, aot)
		}
	}
	for round := 1 - r.Warmups; round <= r.Rounds; round++ {
		seed := 101 + round*17
		a, b := expected(seed, n)
		env[1] = "BENCH_SEED=" + strconv.Itoa(seed)
		env[2] = "BENCH_TIMED=1"
		for i := range names {
			idx := i
			if round%2 != 0 {
				idx = len(names) - 1 - i
			}
			name := names[idx]
			out, d, peakRSS, err := commandWithUsage(dir, env, bins[name])
			if err != nil {
				return err
			}
			s, err := parse(out, sample{Round: round, Seed: seed, Language: name, Scalar: a, Indexed: b, ProcessMS: d.Seconds() * 1000, PeakRSSBytes: peakRSS}, clis[name] != "")
			if err != nil {
				return fmt.Errorf("%s round %d: %w", name, round, err)
			}
			r.Samples = append(r.Samples, s)
		}
	}
	r.Ratios = computeRatios(r.Samples, []string{"Go", "Rust", "C"})
	if ref != "" {
		r.Comparisons = compare(r.Samples)
	}
	raw, err := json.MarshalIndent(r.report, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, "report.json"), raw, 0600); err != nil {
		return err
	}
	r.summary(names)
	regression := false
	for _, c := range r.Comparisons {
		fmt.Printf("%s %+.2f%% %s\n", c.Metric, c.ChangePercent, c.Decision)
		regression = regression || c.Decision == "regression"
	}
	if gate && regression {
		return errors.New("performance regression, inspect report.json")
	}
	return nil
}
