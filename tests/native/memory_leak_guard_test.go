package native_test

import (
	"context"
	"fmt"
	"github.com/jossecurity/joss/internal/sourceauth"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jossecurity/joss/pkg/analyzer"
	backend "github.com/jossecurity/joss/pkg/backend/native"
	core "github.com/jossecurity/joss/pkg/core"
	"github.com/jossecurity/joss/pkg/ir"
	"github.com/jossecurity/joss/pkg/parser"
	"github.com/jossecurity/joss/std"
)

// Measure the process after lowering, at the point where a long-lived
// server would start serving requests. RSS includes the Go host in JIT mode.
func TestNativeServerCompilerMemory(t *testing.T) {
	cli := wbBuildJossCLI(t)
	dir := t.TempDir()
	var source strings.Builder
	source.WriteString("int $value = 0\n")
	for i := 0; i < 512; i++ {
		fmt.Fprintf(&source, "int $slot%d = $value + 1\n$value = $slot%d\n", i, i)
	}
	source.WriteString("print($value)\nprint(Memory::rss())\n")
	if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(source.String()), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"0", "1"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		cmd := exec.CommandContext(ctx, cli, "run", "main.joss")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "JOSS_SERVER_MODE="+mode, "JOSS_HOT_RELOAD_URL=")
		output, err := cmd.Output()
		cancel()
		lines := strings.Fields(string(output))
		if err != nil || len(lines) != 2 || lines[0] != "512" {
			t.Fatalf("server mode %s: %v, output %q", mode, err, output)
		}
		rss, err := strconv.ParseInt(lines[1], 10, 64)
		if err != nil || rss <= 0 {
			t.Fatalf("invalid RSS %q", lines[1])
		}
		// Scavenging and resident accounting differ by OS. Report the
		// measured values instead of imposing a fixed Windows threshold.
		t.Logf("%s/%s JOSS_SERVER_MODE=%s RSS=%d bytes", runtime.GOOS, runtime.GOARCH, mode, rss)
	}
}

func TestNative_MemoryDiagnosticsInStandaloneCLI(t *testing.T) {
	cli := wbBuildJossCLI(t)
	for _, test := range []struct {
		name, source string
	}{
		{"RSS", `print(Memory::rss() > 0);`},
		{"RSSUnavailable", `
bool $missingBefore = __joss_memory_rss_delta(0, 8192) == 0;
bool $missingNow = __joss_memory_rss_delta(8192, 0) == 0;
bool $decreased = __joss_memory_rss_delta(8192, 4096) == -4096;
bool $increased = __joss_memory_rss_delta(4096, 8192) == 4096;
var $diff = Memory::diff({"rss_bytes": 0});
print($missingBefore && $missingNow && $decreased && $increased && $diff["rss_delta"] == 0);
`},
		{"trim", `Memory::trim(); print(true);`},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "main.joss")
			if err := os.WriteFile(file, []byte(test.source), 0600); err != nil {
				t.Fatal(err)
			}
			artifact := filepath.Join(dir, "memory")
			if runtime.GOOS == "windows" {
				artifact += ".exe"
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			run := func(executable string, args ...string) string {
				t.Helper()
				cmd := exec.CommandContext(ctx, executable, args...)
				cmd.Dir = dir
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("%v: %v\n%s", cmd.Args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			if got := run(cli, "run", file); got != "true" {
				t.Fatalf("JIT output = %q, want true", got)
			}
			run(cli, "build", file, "--native", "-o", artifact)
			if got := run(artifact); got != "true" {
				t.Fatalf("AOT output = %q, want true", got)
			}
		})
	}
}

func TestNative_MemoryAdaptiveThreshold(t *testing.T) {
	const source = `
public func simulate(int $pause, int $headroom, int $allocated = 26000) : int {
    int $sample = JossOS::allocRaw(64)
    __joss_mem_write_word($sample, 1100)
    __joss_mem_write_word($sample + 8, 1100 + $pause)
    __joss_mem_write_word($sample + 16, $allocated)
    __joss_mem_write_word($sample + 24, $headroom)
    __joss_mem_write_word($sample + 32, 1000)
    __joss_mem_write_word($sample + 40, 16000)
    int $goal = __joss_gc_pace_native(20000, 22000, 40000, 4096, $sample)
    JossOS::freeRaw($sample)
    return $goal
}
print(simulate(1, -1))
print(simulate(180, -1))
print(simulate(180, -1, 16000))
print(simulate(180, 8192))
print(simulate(180, -2))
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/adaptive_threshold.joss>", source)
	got := strings.ReplaceAll(strings.TrimSpace(stdout), "\r\n", "\n")
	if want := "40000\n60000\n40000\n28192\n24096"; got != want || stderr != "" {
		t.Fatalf("adaptive goals = %q, stderr = %q, want %q", got, stderr, want)
	}
}

func TestNative_MemoryWorkerCapacity(t *testing.T) {
	const source = `print(Memory::gcStats()["worker_capacity"])`
	exe := buildNativeTestServerExe(t, source, "worker_capacity")
	run := func(cmd *exec.Cmd) int {
		t.Helper()
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", cmd.Args, err, output)
		}
		count, err := strconv.Atoi(strings.TrimSpace(string(output)))
		if err != nil || count < 1 {
			t.Fatalf("%v: invalid worker capacity %q", cmd.Args, output)
		}
		return count
	}
	want := run(exec.Command(exe))
	path := filepath.Join(t.TempDir(), "worker_capacity.joss")
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	if got := run(exec.Command(wbBuildJossCLI(t), "run", path)); got != want {
		t.Fatalf("JIT worker capacity = %d; AOT = %d", got, want)
	}
	switch runtime.GOOS {
	case "linux":
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(status), "\n") {
			if allowed, found := strings.CutPrefix(line, "Cpus_allowed_list:"); found {
				first := strings.FieldsFunc(strings.TrimSpace(allowed), func(r rune) bool { return r == '-' || r == ',' })
				if len(first) == 0 {
					t.Fatalf("empty CPU affinity: %q", line)
				}
				if got := run(exec.Command("taskset", "-c", first[0], exe)); got != 1 {
					t.Fatalf("one-CPU affinity reported capacity %d", got)
				}
				return
			}
		}
		t.Fatal("Linux process has no Cpus_allowed_list")
	case "darwin":
		if active := run(exec.Command("sysctl", "-n", "hw.activecpu")); active != want {
			t.Fatalf("worker capacity = %d; active CPUs = %d", want, active)
		}
	}
}

func compileAndRunNativeMemoryProbe(t *testing.T, name, src string) (string, string) {
	t.Helper()
	p := parser.NewParser(parser.NewLexer(src))
	astProg := p.ParseProgram()
	if len(p.Errors()) > 0 {
		t.Fatalf("parse errors: %v", p.Errors())
	}
	unitPath := name + ".joss"
	var grant sourceauth.Grant
	if strings.HasPrefix(name, "<std/") {
		unitPath = name
		grant = sourceauth.Embedded(unitPath, astProg, true)
	}
	units := append([]analyzer.SourceUnit{{Path: unitPath, Program: astProg, Authority: grant}}, std.GetStdlibUnits()...)
	prep := analyzer.PrepareProgram(units, core.BuildAnalysisEnvironment())
	if prep.HasErrors() {
		t.Fatalf("analyze errors: %v", prep.Diagnostics)
	}
	reach := analyzer.BuildReachabilityGraph(prep, analyzer.ReachabilityOptions{Entrypoint: unitPath})
	if !reach.IsFunctionReachable("__joss_gc_should_manage") {
		t.Fatal("pure-Joss memory policies are not reachable")
	}
	irProg, err := ir.NewLowerer(prep, reach).LowerProgram(name)
	if err != nil {
		t.Fatalf("lower error: %v", err)
	}
	for _, required := range []string{"__joss_gc_should_manage", "__joss_gc_allocate", "__joss_gc_scan_range", "__joss_gc_scan_roots", "__joss_gc_trace", "__joss_gc_sweep"} {
		if irProg.Functions[required] == nil {
			var gcUnitDetails []string
			for _, unit := range prep.Units {
				if strings.Contains(filepath.ToSlash(unit.Path), "mem/gc.joss") {
					gcUnitDetails = append(gcUnitDetails, fmt.Sprintf("%s reachable=%v statements=%d", unit.Path, reach.IsFileReachable(unit.Path), len(unit.Program.Statements)))
					for _, stmt := range unit.Program.Statements {
						if fn, ok := stmt.(*parser.MethodStatement); ok && fn.Name != nil {
							gcUnitDetails = append(gcUnitDetails, fn.Name.Value)
						}
					}
				}
			}
			t.Fatalf("missing required pure-Joss memory policy %s: %v\nIR:\n%s", required, gcUnitDetails, irProg.Dump())
		}
	}
	if err := ir.NewVerifier().Verify(irProg); err != nil {
		t.Fatalf("verify error: %v\nIR:\n%s", err, irProg.Dump())
	}
	safeName := strings.NewReplacer("<", "", ">", "", "/", "_", "\\", "_").Replace(name)
	outPath := filepath.Join(t.TempDir(), safeName)
	if runtime.GOOS == "windows" {
		outPath += ".exe"
	}
	if _, err := backend.BuildProgram(irProg, backend.BuildOptions{
		Target:     backend.Target{OS: runtime.GOOS, Arch: runtime.GOARCH},
		Backend:    backend.BackendAuto,
		OutputPath: outPath,
	}); err != nil {
		t.Fatalf("native build failed: %v\nIR:\n%s", err, irProg.Dump())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, outPath)
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			t.Fatalf("native memory probe %s exceeded 60s: %v", name, ctx.Err())
		}
		t.Fatalf("native execution failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	return stdout.String(), stderr.String()
}

func TestNative_OwnedScopeRestoresRequestArena(t *testing.T) {
	const source = `
joss_req_arena_begin()
string $body = str_repeat("a", 1600)
int $before = Memory::arenaUsed()
int $scope = joss_owned_scope_begin()
string $copy = str_repeat("b", 2300)
int $during = Memory::arenaUsed()
joss_owned_scope_end($scope)
int $after = Memory::arenaUsed()
joss_req_arena_reset()
bool $retained = strlen($copy) == 2300 && $copy == str_repeat("b", 2300)
joss_owned_scope_destroy($scope)
print($scope != 0 && $before >= 1600 && $during >= 2300 && $before == $after && $retained && Memory::arenaUsed() == 0)
`
	out, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/owned_scope_probe.joss>", source)
	if strings.TrimSpace(out) != "true" || stderr != "" {
		t.Fatalf("request scope restoration failed: stdout=%q stderr=%q", out, stderr)
	}
}

func TestNative_CacheSnapshotSurvivesRequestReset(t *testing.T) {
	source := `
__joss_http_request_begin()
string $requestKey = "request-" . str_repeat("a", 80)
string $nestedKey = "nested-" . str_repeat("b", 80)
map $data = {}
$data[$nestedKey] = "original"
bool $stored = Cache::put($requestKey, $data, 60)
__joss_http_request_end()

__joss_http_request_begin()
string $noise = str_repeat("x", 4096)
string $key = "request-" . str_repeat("a", 80)
string $lookup = "nested-" . str_repeat("b", 80)
mixed $read = Cache::get($key, {})
Cache::forget($key)
print($stored && ($read[$lookup] == "original") && !Cache::has($key) && (strlen($noise) == 4096))
__joss_http_request_end()
`
	out, stderr := compileAndRunNativeMemoryProbe(t, "cache_snapshot_requests", source)
	if strings.TrimSpace(out) != "true" {
		t.Fatalf("cache snapshot did not retain its request data: stdout=%q stderr=%q", out, stderr)
	}
}

func TestNative_MemorySessionSnapshotsEvictLeastRecentlyUsed(t *testing.T) {
	t.Setenv("SESSION_DRIVER", "memory")
	t.Setenv("SESSION_MAX_ENTRIES", "2")
	source := `
__joss_http_request_begin()
bool $stored = __joss_session_save("one", "memory", {"value": "first"}) && __joss_session_save("two", "memory", {"value": "second"})
__joss_http_request_end()

__joss_http_request_begin()
map $one = __joss_session_load("one", "memory")
$one["value"] = "changed"
$stored = __joss_session_save("three", "memory", {"value": "third"}) && $stored
__joss_http_request_end()

__joss_http_request_begin()
map $first = __joss_session_load("one", "memory")
map $second = __joss_session_load("two", "memory")
map $third = __joss_session_load("three", "memory")
print($stored)
print($first["value"])
print(count($second))
print($third["value"])
__joss_http_request_end()
`
	out, stderr := compileAndRunNativeMemoryProbe(t, "memory_session_lru", source)
	if got := strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n")); got != "true\nfirst\n0\nthird" {
		t.Fatalf("memory session snapshots or eviction mismatch: stdout=%q stderr=%q", out, stderr)
	}
}

func TestNative_MemoryCollectionWaitsForActiveArena(t *testing.T) {
	source := `
__joss_http_request_begin()
int $during = Memory::gcCollect()
bool $trimmedDuring = Memory::trim()
__joss_http_request_end()
bool $trimmedAfter = Memory::trim()
print(($during == 0) && !$trimmedDuring && $trimmedAfter)
`
	out, stderr := compileAndRunNativeMemoryProbe(t, "gc_request_boundary", source)
	if strings.TrimSpace(out) != "true" {
		t.Fatalf("expected GC to wait for request cleanup: stdout=%q stderr=%q", out, stderr)
	}
}

func TestNative_HTTPRequestUUIDReleasesEntropyBuffer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("uses Linux process RSS to detect leaked native pages")
	}
	source := `
public func issueGuestIds(int $count): void {
    int $i = 0
    while ($i < $count) {
        __joss_http_request_begin()
        string $id = UUID::v4()
        guard (strlen($id) == 36) : { throw "invalid UUID" }
        __joss_http_request_end()
        $i++
    }
}
issueGuestIds(128)
int $before = Memory::rss()
issueGuestIds(2048)
int $after = Memory::rss()
print($before)
print($after)
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "guest_uuid_raw_memory", source)
	lines := strings.Fields(stdout)
	if len(lines) != 2 || stderr != "" {
		t.Fatalf("unexpected RSS output: stdout=%q stderr=%q", stdout, stderr)
	}
	before, beforeErr := strconv.ParseInt(lines[0], 10, 64)
	after, afterErr := strconv.ParseInt(lines[1], 10, 64)
	// The regression leaks one 4 KiB page per UUID, over 8 MiB for this batch.
	if beforeErr != nil || afterErr != nil || before <= 0 || after <= 0 || after-before > 2*1024*1024 {
		t.Fatalf("RSS grew from %d to %d while generating HTTP guest UUIDs", before, after)
	}
}

func TestNative_CacheReclaimsExpiredScopesOnUnrelatedRead(t *testing.T) {
	const source = `
Cache::put("permanent", "keep")
Cache::put("renewed", "old", 1)
Cache::put("renewed", "new", 60)
string $body = str_repeat("x", 65536)
int $i = 0
while ($i < 128) {
    guard (Cache::put("short-" . strval($i), $body, 1)) : { throw "cache put failed" }
    $i++
}
sleep(2)
int $before = Memory::rss()
__joss_http_request_begin()
bool $ok = Cache::get("permanent") == "keep"
__joss_http_request_end()
int $after = Memory::rss()
print($ok && Cache::get("renewed") == "new" && !Cache::has("short-0") && !Cache::has("short-127"))
print($before)
print($after)
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "cache_expired_owners", source)
	fields := strings.Fields(stdout)
	if len(fields) != 3 || fields[0] != "true" || stderr != "" {
		t.Fatalf("cache expiry: stdout=%q stderr=%q", stdout, stderr)
	}
	before, err1 := strconv.ParseInt(fields[1], 10, 64)
	after, err2 := strconv.ParseInt(fields[2], 10, 64)
	if err1 != nil || err2 != nil || before <= 0 || after <= 0 {
		t.Fatalf("invalid RSS samples: %q", stdout)
	}
	// Linux unmaps the 8 MiB of private snapshots synchronously.
	if runtime.GOOS == "linux" && before-after < 4<<20 {
		t.Fatalf("expired scopes retained: RSS %d -> %d", before, after)
	}
	t.Logf("RSS before and after unrelated read: %d -> %d", before, after)
}

func TestNative_MemoryWatchdogFragmentationPolicy(t *testing.T) {
	const source = `
int $reserved = 25165824
int $live = 3145728
int $free = 17825792
guard (JossMemDiagnostics::classifyOrigin(0, 0, $live, 16777216, 0, 0, 1, 0) != "joss_fragmentation") : { throw "reserve boundary" }
guard (JossMemDiagnostics::classifyOrigin(0, 0, $reserved >> 2, $reserved, 0, 0, 1, 0) != "joss_fragmentation") : { throw "live boundary" }
guard (JossMemDiagnostics::classifyOrigin(0, 0, $live, $reserved, 0, 0, 1, 0) == "joss_fragmentation") : { throw "missed low occupancy" }
guard (JossMemDiagnostics::fragmentTrimDue(true, $reserved, $free, $live, false)) : { throw "first check" }
guard (JossMemDiagnostics::fragmentTrimDue(true, $reserved, $free, $live, false)) : { throw "deferred check lost" }
JossMemDiagnostics::$peakRss = 67108864
JossMemDiagnostics::recordSweep(true, $reserved, $reserved, true, 33554432)
guard (!JossMemDiagnostics::droppedAfterPeak(33554432, JossMemDiagnostics::$peakRss)) : { throw "stale peak" }
guard (JossMemDiagnostics::droppedAfterPeak(16777216, JossMemDiagnostics::$peakRss)) : { throw "next drop" }
guard (!JossMemDiagnostics::fragmentTrimDue(true, $reserved, $free, $live, false)) : { throw "duplicate sweep" }
guard (JossMemDiagnostics::fragmentTrimDue(true, $reserved, $free, $live, true)) : { throw "pressure ignored" }
guard (JossMemDiagnostics::fragmentTrimDue(true, $reserved + 262144, $free, $live, false)) : { throw "growth ignored" }
// A 60 KiB transient mapping in the media workload was enough to trigger
// another preventive sweep every 64 accepts, despite an identical peak.
JossMemDiagnostics::recordSweep(true, $reserved + 61440, $reserved, false, 33554432)
JossMemDiagnostics::recordSweep(true, $reserved, $reserved, false, 33554432)
guard (!JossMemDiagnostics::fragmentTrimDue(true, $reserved + 61440, $free, $live, false)) : { throw "transient mapping" }
guard (JossMemDiagnostics::fragmentTrimDue(true, $reserved + 61441, $free, $live, false)) : { throw "new peak" }
JossMemDiagnostics::recordSweep(true, $reserved, $reserved + 262144, false, 33554432)
guard (!JossMemDiagnostics::fragmentTrimDue(true, $reserved + 262144, $free, $live, false)) : { throw "post-sweep peak" }
guard (JossMemDiagnostics::fragmentTrimDue(true, $reserved, $live - 1, $live, false)) : { throw "insufficient reuse" }
guard (!JossMemDiagnostics::fragmentTrimDue(false, $reserved, 0, $reserved, false)) : { throw "false positive" }
print(JossMemDiagnostics::fragmentTrimDue(true, $reserved, $free, $live, false))
`
	assertJITAndAOTOutput(t, wbBuildJossCLI(t), source, "true")
}

func TestNative_MemoryWatchdogReusesSparseSlabs(t *testing.T) {
	// Keep all allocations live during the burst, then retain one string
	// every 32 entries. Each surviving page is sparse but cannot be moved.
	const source = `
public func seedSurvivors(): array<string> {
    array<string> $values = []
    array<string> $keep = []
    int $i = 0
    while ($i < 10240) {
        $values[] = str_repeat("x", 1024) . strval($i)
        ($i % 32 == 0) ? { $keep[] = $values[$i] }
        $i++
    }
    return $keep
}
public func clobberWatchdogStack(): int {
    int $a0 = 0
    int $a1 = 0
    int $a2 = 0
    int $a3 = 0
    int $a4 = 0
    int $a5 = 0
    int $a6 = 0
    int $a7 = 0
    return $a0 + $a1 + $a2 + $a3 + $a4 + $a5 + $a6 + $a7
}
public func runWatchdogProbe(): bool {
    array<string> $kept = seedSurvivors()
    clobberWatchdogStack()
    Memory::gcCollect()
    int $i = 0
    while ($i < 4) {
        JossMemDiagnostics::$watchdogTicks = 63
        __joss_memory_watchdog_tick()
        $i++
    }
    return $kept[1] == str_repeat("x", 1024) . "32" && $kept[319] == str_repeat("x", 1024) . "10208"
}
print(runWatchdogProbe())
`
	dir := t.TempDir()
	file := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(file, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "watchdog")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	cli := wbBuildJossCLI(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, cli, "build", file, "-o", exe)
	build.Dir = dir
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, output)
	}
	for _, cmd := range []*exec.Cmd{exec.CommandContext(ctx, cli, "run", file), exec.CommandContext(ctx, exe)} {
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "JOSS_MEM_PROFILE=1", "MEMORY_AUTO_TRIM_MB=0")
		var stderr strings.Builder
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		log := stderr.String()
		if err != nil || strings.TrimSpace(string(out)) != "true" || strings.Count(log, "alta fragmentacion de heap") < 2 {
			t.Fatalf("%v: expected survivors and at least two alerts, got %v, stdout=%q\n%s", cmd.Args, err, out, log)
		}
		profiles, swept, reused := 0, 0, 0
		for _, line := range strings.Split(log, "\n") {
			if !strings.HasPrefix(line, "[MEM-PROFILE] RSS: ") {
				continue
			}
			profiles++
			header, pair, ok := strings.Cut(line, " | pre ")
			pre, post, paired := strings.Cut(pair, " | post ")
			if !ok || !paired || !strings.Contains(header, "busy=false") {
				t.Fatalf("missing isolated profile: %s", line)
			}
			read := func(sample, key string) int64 {
				t.Helper()
				for _, field := range strings.Fields(sample) {
					if value, found := strings.CutPrefix(field, key+"="); found {
						n, err := strconv.ParseInt(value, 10, 64)
						if err == nil {
							return n
						}
					}
				}
				t.Fatalf("missing %s in %s", key, sample)
				return 0
			}
			delta := read(post, "collections") - read(pre, "collections")
			if strings.Contains(log, "alta fragmentacion de heap") {
				live, reserved := read(post, "live"), read(post, "reserved")
				if reserved <= 16<<20 || read(post, "objects") <= 0 || read(post, "arena") < 0 {
					t.Fatalf("invalid sparse heap sample: %s", line)
				}
				if live >= reserved/4 && delta == 0 && strings.Contains(header, "requested=false") {
					// Pre-reclaim conservative stack hold before GC released dead $values.
					continue
				}
			}
			if read(post, "total_pause_ns") < read(pre, "total_pause_ns") || read(post, "released") < read(pre, "released") {
				t.Fatalf("nonmonotonic GC counters: %s", line)
			}
			switch {
			case delta == 1 && strings.Contains(header, "requested=true"):
				swept++
			case delta == 0 && strings.Contains(header, "requested=false"):
				reused++
			default:
				t.Fatalf("inconsistent watchdog profile: %s", line)
			}
		}
		if profiles != 4 || swept == 0 || reused == 0 {
			t.Fatalf("%v: expected initial sweep and subsequent reuse; got %d profiles, %d sweeps, %d skipped\n%s", cmd.Args, profiles, swept, reused, log)
		}
	}
}

func TestNative_MemoryWatchdogRearmsAfterRecovery(t *testing.T) {
	source := `
print(JossMemDiagnostics::watchRssLimit(1048575, 1));
print(JossMemDiagnostics::watchRssLimit(1048576, 1));
print(JossMemDiagnostics::watchRssLimit(0, 1));
print(JossMemDiagnostics::watchRssLimit(2097152, 1));
print(JossMemDiagnostics::watchRssLimit(1048575, 1));
print(JossMemDiagnostics::watchRssLimit(1048576, 1));
print(JossMemDiagnostics::watchRssLimit(1048576, 0));
print(JossMemDiagnostics::watchRssLimit(1048576, 1));
print(JossMemDiagnostics::watchTrimLimit(1048576, 1));
print(JossMemDiagnostics::watchTrimLimit(2097152, 1));
print(JossMemDiagnostics::watchTrimLimit(1048575, 1));
print(JossMemDiagnostics::watchTrimLimit(1048576, 1));
print(JossMemDiagnostics::droppedAfterPeak(16777216, 16777216));
print(JossMemDiagnostics::droppedAfterPeak(12582912, 16777216));
print(JossMemDiagnostics::droppedAfterPeak(12582911, 16777216));
print(JossMemDiagnostics::droppedAfterPeak(0, 16777216));
print(JossMemDiagnostics::droppedAfterPeak(1048576, 8388608));
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "memory_watchdog_recovery", source)
	want := "false\ntrue\nfalse\nfalse\nfalse\ntrue\nfalse\ntrue\ntrue\nfalse\nfalse\ntrue\nfalse\nfalse\ntrue\nfalse\nfalse"
	if got := strings.TrimSpace(strings.ReplaceAll(stdout, "\r\n", "\n")); got != want || stderr != "" {
		t.Fatalf("watchdog: stdout %q, stderr %q, want %q", got, stderr, want)
	}
}

// TestNative_MemoryDiagnosticsAndLeakGuard verifies Rust-inspired Memory::*
// debugging primitives and acts as an automated CI growth guard that prints a
// clear Spanish diagnostic warning if unbounded memory growth is detected.
func TestNative_SmallMapsUseSparseStorage(t *testing.T) {
	source := `
public func checkMaps(): void {
    int $before = intval(Memory::gcStats()["bytes_allocated"])
    array $keep = []
    int $i = 0
    while ($i < 64) {
        map $entry = {"id": $i, "ready": 1}
        $keep [] = $entry
        $i = $i + 1
    }
    int $added = intval(Memory::gcStats()["bytes_allocated"]) - $before
    guard ($added > 0 && $added < 2097152) : {
        throw "small map storage exceeded budget"
    }
    map $entry = $keep[63]
    map_delete($entry, "ready")
    $entry["ready"] = 3
    int $sum = 0
    foreach ($entry as $key => $value) {
        $sum = $sum + intval($value)
    }
    guard ($sum == 66 && count($entry) == 2 && array_key_exists("ready", $entry)) : {
        throw "map iteration or reinsertion failed"
    }
    print("SPARSE_MAP_OK")
}
checkMaps()
`
	stdout, _ := compileAndRunNativeMemoryProbe(t, "small_maps", source)
	if !strings.Contains(stdout, "SPARSE_MAP_OK") {
		t.Fatalf("unexpected output: %q", stdout)
	}
}

func TestNative_MemoryDiagnosticsAndLeakGuard(t *testing.T) {
	src := `
public func runMemoryProbe(): void {
	var $s = "hola mundo joss"
	var $szStr = Memory::sizeOf($s)
	($szStr < 16) ? {
		print("FAIL_SIZEOF_STR")
	}

	var $arr = [1, 2, 3, 4]
	var $szArr = Memory::sizeOf($arr)
	($szArr < 32) ? {
		print("FAIL_SIZEOF_ARR")
	}

	var $rss = Memory::rss()
	($rss <= 0) ? {
		print("FAIL_RSS")
	}

	// Warmup + baseline snapshot
	Memory::gcCollect()
	Memory::trim()
	var $snap1 = Memory::snapshot()

	// 1) Cache put + get + forget 2000 cycles (must NOT grow unboundedly)
	var $payload = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	$payload = $payload . $payload . $payload . $payload
	$payload = $payload . $payload . $payload . $payload
	var $i = 0
	while ($i < 2000) {
		Cache::put("leak_guard_key", $payload, 60)
		var $v = Cache::get("leak_guard_key", "")
		(strlen(strval($v)) < 100) ? {
			print("FAIL_CACHE_GET")
		}
		Cache::forget("leak_guard_key")
		$i = $i + 1
	}

	Memory::gcCollect()
	Memory::trim()
	var $okCache = Memory::checkGrowth($snap1, 16 * 1024 * 1024, "Cache put/get/forget 2000 ciclos")
	(!$okCache) ? {
		print("FAIL_CACHE_GROWTH")
	}

	// 2) Intentional tight threshold check to verify warning log format
	var $snap2 = Memory::snapshot()
	var $keep = []
	var $j = 0
	while ($j < 200) {
		array_push($keep, $payload . strval($j))
		$j = $j + 1
	}
	var $warnTriggered = Memory::checkGrowth($snap2, 1024, "prueba_alerta_crecimiento")
	($warnTriggered) ? {
		print("FAIL_WARN_NOT_TRIGGERED")
	}

	print(Memory::report())
	print("MEMORY_GUARD_OK")
}
runMemoryProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "memory_guard", src)
	if strings.Contains(stdout, "FAIL_") {
		t.Fatalf("Advertencia ⚠️ se ha detectado falla en la memoria (MemoryDiagnosticsAndLeakGuard) en [stdout=%s | stderr=%s], se está detectando un crecimiento.", strings.TrimSpace(stdout), strings.TrimSpace(stderr))
	}
	if !strings.Contains(stdout, "MEMORY_GUARD_OK") {
		t.Fatalf("expected MEMORY_GUARD_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
	if !strings.Contains(stdout, "Memory[RSS:") {
		t.Fatalf("expected Memory::report() output, got stdout=%q", stdout)
	}
	if !strings.Contains(stderr, "Advertencia ⚠️ se ha detectado falla en la memoria (prueba_alerta_crecimiento)") ||
		!strings.Contains(stderr, "se está detectando un crecimiento.") {
		t.Fatalf("expected Spanish memory growth warning on stderr, got: %q", stderr)
	}
	fmt.Printf("Memory guard verified:\n%s\nExpected alert sample:\n%s\n", strings.TrimSpace(stdout), strings.TrimSpace(stderr))
}

func TestNative_MemoryRegionExplicitAndOwnership(t *testing.T) {
	src := `
public func runRegionProbe(): void {
	explicit u8 $tag = 65
	own<int> $owner = 42
	int $moved = move $owner
	int $sz = sizeof(explicit u8)
	int $i = 0
	while ($i < 1000) {
		region $arena(4096) {
			int $x = $i + 1
			($x == 0) ? {
				print("FAIL_REGION")
			}
		}
		$i = $i + 1
	}
	print($tag)
	print($moved)
	print($sz)
	print("REGION_OK")
}
runRegionProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "region_ownership", src)
	if !strings.Contains(stdout, "65") || !strings.Contains(stdout, "42") || !strings.Contains(stdout, "REGION_OK") {
		t.Fatalf("expected 65, 42, REGION_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

const transferProbe = `
public func main(): int {
    int $base = __joss_raw_allocate(48, 1)
    guard ($base != 0 && $base % 16 == 0) : { return 1 }
    guard (__joss_mem_read_word($base + 40) == 0) : { return 2 }
    __joss_mem_write_word($base, 1)
    __joss_mem_write_word($base + 8, 2)
    __joss_mem_write_word($base + 16, 3)
    JossOS::copyRaw($base + 3, $base, 21)
    guard (__joss_mem_read_word($base) == 16777217) : { return 3 }
    guard (__joss_mem_read_word($base + 8) == 33554432) : { return 4 }
    guard (__joss_mem_read_word($base + 16) == 50331648) : { return 5 }
    JossOS::copyRaw($base, $base + 3, 21)
    JossOS::copyRaw($base + 9, $base, 17)
    guard (__joss_mem_read_word($base + 8) == 258) : { return 6 }
    guard (__joss_mem_read_word($base + 16) == 512) : { return 7 }
    guard (__joss_mem_read_word($base + 24) == 768) : { return 8 }
    guard (__joss_raw_resize($base, 48, -1) == 0) : { return 9 }
    guard (__joss_mem_read_word($base) == 1) : { return 10 }
    __joss_raw_release($base)
    return 0
}`

func TestNativeMemoryTransfer(t *testing.T) {
	const name = "<std/mem/transfer_probe.joss>"
	assertNativeProbeSuccess(t, lowerTestProgram(t, transferProbe, name, backend.HostTarget(), true))
}

// Export only fixed test sources. An external file must never acquire a
// standard-library grant through the test harness.
func TestAndroidMemoryImages(t *testing.T) {
	dir := os.Getenv("JOSS_ANDROID_PROBE_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	target := backend.Target{OS: "android", Arch: "arm64"}
	for _, probe := range []struct{ name, source string }{
		{"transfer", transferProbe},
		{"growth", memoryGrowthProbe},
		{"buffer", bufferOwnerSource},
	} {
		t.Run(probe.name, func(t *testing.T) {
			unit := "<std/mem/" + probe.name + "_probe.joss>"
			if probe.name == "buffer" {
				unit = "buffer_owner"
			}
			program := lowerTestProgram(t, probe.source, unit, target, true)
			path := filepath.Join(dir, probe.name)
			if _, err := backend.BuildProgram(program, backend.BuildOptions{
				Target: target, Backend: backend.BackendAuto, OutputPath: path,
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNative_PureJossOSMemory(t *testing.T) {
	src := `
public func runOSMemProbe(): void {
	int $buf = JossOS::allocRaw(24)
	guard ($buf != 0) : {
		print("FAIL_ALLOC")
		return
	}
	(($buf % 16) != 0) ? { print("FAIL_ALIGNMENT") }
	__joss_mem_write_word($buf, 1)
	__joss_mem_write_word($buf + 8, 2)
	JossOS::copyRaw($buf + 1, $buf, 15)
	((__joss_mem_read_word($buf) != 257) || (__joss_mem_read_word($buf + 8) != 512)) ? {
		print("FAIL_OVERLAP_RIGHT")
	}
	JossOS::copyRaw($buf, $buf + 1, 15)
	JossOS::copyRaw($buf, $buf, 16)
	JossOS::copyRaw($buf + 1, $buf, 0)
	((__joss_mem_read_word($buf) != 1) || (__joss_mem_read_word($buf + 8) != 2)) ? {
		print("FAIL_OVERLAP_LEFT")
	}
	__joss_mem_write_word($buf, 123)
	__joss_mem_write_word($buf + 8, 258)
	((__joss_raw_allocate(-1, 1) != 0) || (__joss_raw_resize($buf, 24, -1) != 0)) ? {
		print("FAIL_NEGATIVE_SIZE")
		return
	}
	((__joss_raw_resize($buf, -1, 24) != 0) || (__joss_raw_reallocate($buf, -1) != 0)) ? {
		print("FAIL_NEGATIVE_SIZE")
		return
	}
	int $copy = JossOS::allocRaw(24)
	guard ($copy != 0) : {
		JossOS::freeRaw($buf)
		print("FAIL_COPY_ALLOC")
		return
	}
	__joss_mem_write_word($copy + 8, 1023)
	JossOS::copyRaw($copy, $buf, 9)
	((__joss_mem_read_word($copy) != 123) || (__joss_mem_read_word($copy + 8) != 770)) ? {
		print("FAIL_COPY")
	}
	JossOS::zeroRaw($copy, 9)
	((__joss_mem_read_word($copy) != 0) || (__joss_mem_read_word($copy + 8) != 768)) ? {
		print("FAIL_ZERO")
	}
	JossOS::freeRaw($copy)
	int $failed = JossOS::reallocRaw($buf, 9223372036854775791)
	guard ($failed == 0) : {
		JossOS::freeRaw($failed)
		print("FAIL_RESIZE_LIMIT")
		return
	}
	(__joss_mem_read_word($buf) != 123) ? {
		print("FAIL_RESIZE_OLD_CONTENTS")
	}
	int $next = JossOS::reallocRaw($buf, 8192)
	guard ($next != 0) : {
		JossOS::freeRaw($buf)
		print("FAIL_RESIZE")
		return
	}
	((__joss_mem_read_word($next) != 123) || (__joss_mem_read_word($next + 8) != 258)) ? {
		print("FAIL_RESIZE_CONTENTS")
	}
	$buf = JossOS::reallocRaw($next, 8)
	guard ($buf != 0) : {
		JossOS::freeRaw($next)
		print("FAIL_SHRINK")
		return
	}
	(__joss_mem_read_word($buf) != 123) ? {
		print("FAIL_SHRINK_CONTENTS")
	}
	JossOS::freeRaw($buf)
	print("OS_FFI_OK")
}
runOSMemProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/os_ffi_mem.joss>", src)
	if strings.Contains(stdout, "FAIL_") || !strings.Contains(stdout, "OS_FFI_OK") {
		t.Fatalf("expected OS_FFI_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_UnsafeRawPointerLoadStore(t *testing.T) {
	src := `
public func runPointerProbe(): void {
	int $address = JossOS::allocRaw(16)
	unsafe {
		explicit *int $word = $address;
		(*$word) = 123456789
		int $loaded = *$word
		($loaded == 123456789) ? {
			print("RAW_POINTER_OK")
		} : {
			print("FAIL_RAW_POINTER")
		}
	}
	JossOS::freeRaw($address)
}
runPointerProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/unsafe_raw_pointer.joss>", src)
	if strings.Contains(stdout, "FAIL_") || !strings.Contains(stdout, "RAW_POINTER_OK") {
		t.Fatalf("expected RAW_POINTER_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_PureJossRuntimeArenaABI(t *testing.T) {
	src := `
public func runRuntimeArenaProbe(): void {
	int $arena = __joss_arena_create(4096)
	int $first = __joss_arena_alloc($arena, 128)
	int $large = __joss_arena_alloc($arena, 20000)
	int $used = __joss_arena_bytes_used($arena)
	int $overflow = __joss_arena_alloc($arena, 9223372036854775807)
	int $invalid = __joss_arena_alloc($arena, -1)
	($overflow != 0 || $invalid != 0 || __joss_arena_bytes_used($arena) != $used) ? {
		print("FAIL_ARENA_SIZE")
	}
	int $shrunk = __joss_arena_reset($arena)
	int $after = __joss_arena_bytes_used($arena)
	int $reused = __joss_arena_alloc($arena, 128)
	(($arena != 0) && ($first != 0) && ($large != 0) && ($used >= 20128) && ($shrunk == 1) && ($after == 0) && ($reused != 0)) ? {
		print("RUNTIME_ARENA_ABI_OK")
	} : {
		print("FAIL_RUNTIME_ARENA_ABI")
	}
	__joss_arena_destroy($arena)
}
runRuntimeArenaProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/pure_joss_runtime_arena_abi.joss>", src)
	if strings.Contains(stdout, "FAIL_") || !strings.Contains(stdout, "RUNTIME_ARENA_ABI_OK") {
		t.Fatalf("expected RUNTIME_ARENA_ABI_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_PureJossByteBuffer(t *testing.T) {
	src := `
public func runBufferProbe(): void {
	var $buf = new JossBuffer(16)
	$buf->ensure(100)
	int $c = $buf->cap()
	$buf->free()
	print($c)
	print("BUFFER_OK")
}
runBufferProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "pure_joss_buffer", src)
	if !strings.Contains(stdout, "128") || !strings.Contains(stdout, "BUFFER_OK") {
		t.Fatalf("expected 128 and BUFFER_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_PureJossCollectionsAndArena(t *testing.T) {
	src := `
public func runCollProbe(): void {
	var $arena = new JossRawArena(4096)
	int $p1 = $arena->alloc(24)
	int $p2 = $arena->alloc(32)
	$arena->reset()
	$arena->free()

	var $vec = new JossRawVec(4)
	$vec->reserve(32)
	int $vc = $vec->cap
	$vec->free()

	(($p1 != 0) && ($p2 > $p1) && ($vc >= 32)) ? {
		print("COLL_ARENA_OK")
	}
}
runCollProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/pure_joss_collections.joss>", src)
	if !strings.Contains(stdout, "COLL_ARENA_OK") {
		t.Fatalf("expected COLL_ARENA_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_PureJossMultiChunkArenaLifecycle(t *testing.T) {
	src := `
public func runArenaLifecycleProbe(): void {
	var $arena = new JossArena(4096)
	var $foreign = new JossArena(4096)
	bool $lazy = ($arena->chunkCount() == 0)
	ArenaHandle $first = $arena->allocChecked(128)
	ArenaHandle $large = $arena->allocChecked(5000)
	ArenaHandle $other = $foreign->allocChecked(128)
	ArenaHandle $unissued = new ArenaHandle(0)
	bool $written = $arena->writeWord($first, 0, 42)
	$arena->writeWord($first, 120, 42)
	bool $separated = !$arena->isHandleValid($other) && !$arena->isHandleValid($unissued)
	bool $bounded = !$arena->writeWord($first, 9223372036854775807, 7)
	ArenaHandle $moved = $arena->moveHandle($first)
	bool $moveOK = !$arena->isHandleValid($first) && ($arena->readWord($moved, 0) == 42)
	bool $allocated = $arena->isHandleValid($large) && ($arena->bytesUsed() >= 5128) && ($arena->chunkCount() == 2)
	$arena->reset()
	bool $reset = ($arena->bytesUsed() == 0) && ($arena->chunkCount() == 1)
	$arena->allocChecked(8)
	$arena->reset()
	ArenaHandle $reused = $arena->allocChecked(128)
	bool $reuseOK = !$arena->isHandleValid($moved) && !$arena->isHandleValid($large) && $arena->isHandleValid($reused) && ($arena->readWord($reused, 0) == 0) && ($arena->readWord($reused, 120) == 0)
	$arena->destroy()
	$foreign->destroy()
	bool $destroyed = !$arena->isHandleValid($reused) && ($arena->chunkCount() == 0)
	($lazy && $written && $separated && $bounded && $moveOK && $allocated && $reset && $reuseOK && $destroyed) ? {
		print("JOSS_ARENA_LIFECYCLE_OK")
	} : {
		print("FAIL_JOSS_ARENA_LIFECYCLE")
	}
}
runArenaLifecycleProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "pure_joss_arena_lifecycle", src)
	if strings.Contains(stdout, "FAIL_") || !strings.Contains(stdout, "JOSS_ARENA_LIFECYCLE_OK") {
		t.Fatalf("expected JOSS_ARENA_LIFECYCLE_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_PureJossGarbageCollector(t *testing.T) {
	src := `
public func runGCProbe(): void {
	var $gc = new JossGC()
	int $i = 0
	while ($i < 200) {
		int $p = $gc->alloc(64)
		($i < 10) ? {
			$gc->addRoot($p)
		}
		$i = $i + 1
	}
	int $freed = $gc->collect()
	int $live = $gc->liveCount()
	$gc->freeAll()
	print($freed)
	print($live)
	print("PURE_GC_OK")
}
runGCProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "pure_joss_gc", src)
	if !strings.Contains(stdout, "190") || !strings.Contains(stdout, "10") || !strings.Contains(stdout, "PURE_GC_OK") {
		t.Fatalf("expected 190, 10, PURE_GC_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_RuntimeGCCollectsUnreachableCycleThroughJossTrace(t *testing.T) {
	src := `
public func makeUnreachableCycle(): void {
	array<mixed> $left = []
	array<mixed> $right = []
	array_push($left, $right)
	array_push($right, $left)
}

public func clobberStack(): int {
	int $sum = 0
	int $i = 0
	while ($i < 2048) {
		$sum = $sum + $i
		$i = $i + 1
	}
	return $sum
}

public func runCycleProbe(): void {
	map<string, int> $before = Memory::gcStats()
	int $i = 0
	while ($i < 1000) {
		makeUnreachableCycle()
		$i = $i + 1
	}
	clobberStack()
	int $freed = Memory::gcCollect()
	map<string, int> $after = Memory::gcStats()
	bool $statsMatch = ($after["objects_reclaimed"] - $before["objects_reclaimed"] >= $freed) && ($after["bytes_reclaimed"] > $before["bytes_reclaimed"]) && ($after["bytes_allocated"] >= $after["bytes_live"])
	($freed >= 100 && $statsMatch) ? {
		print("JOSS_TRACE_CYCLE_OK")
	} : {
		print("FAIL_JOSS_TRACE_CYCLE")
	}
}
runCycleProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "joss_trace_cycle", src)
	if strings.Contains(stdout, "FAIL_") || !strings.Contains(stdout, "JOSS_TRACE_CYCLE_OK") {
		t.Fatalf("expected JOSS_TRACE_CYCLE_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_RuntimeGCReportsReservedReusableAndReleasedMemory(t *testing.T) {
	source := `
public func makeTemporaryStrings(): void {
	int $i = 0
	while ($i < 32) {
		string $small = str_repeat("x", 256)
		string $large = str_repeat("y", 8192)
		$i = $i + 1
	}
}
makeTemporaryStrings()
map<string, int> $before = Memory::gcStats()
int $reclaimed = Memory::gcCollect()
map<string, int> $after = Memory::gcStats()
print($reclaimed > 0)
print($before["bytes_reserved"] >= $before["bytes_live"])
print($after["bytes_reserved"] < $before["bytes_reserved"])
print($after["bytes_reusable"] > $before["bytes_reusable"])
print($after["bytes_released"] > $before["bytes_released"])
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "gc_platform_memory", source)
	if got := strings.Fields(stdout); strings.Join(got, " ") != "true true true true true" {
		t.Fatalf("unexpected GC memory counters: stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_RuntimeGCReleasesEmptySlabsAndPreservesLiveStrings(t *testing.T) {
	const source = `
public func fillSlabs(): string {
    array<string> $values = []
    int $i = 0
    while ($i < 1536) {
        $values[] = str_repeat("x", 1024) . strval($i)
        $i++
    }
    return $values[700]
}
string $kept = fillSlabs()
map<string, int> $before = Memory::gcStats()
Memory::gcCollect()
map<string, int> $after = Memory::gcStats()
print($before["bytes_reserved"] - $after["bytes_reserved"] >= 262144)
print($after["bytes_released"] - $before["bytes_released"] >= 262144)
print($after["bytes_reusable"] >= 0 && $after["bytes_reusable"] <= $after["bytes_reserved"])
string $second = fillSlabs()
Memory::gcCollect()
print($kept == str_repeat("x", 1024) . "700" && $kept == $second)
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "gc_empty_slabs", source)
	if strings.Join(strings.Fields(stdout), " ") != "true true true true" || stderr != "" {
		t.Fatalf("slab release and reuse: stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_RuntimeGCScansExplicitRootRanges(t *testing.T) {
	src := `
private func scanRootRanges(): bool {
	int $storage = JossOS::allocRaw(136)
	guard ($storage != 0) : { return false }
	int $roots = $storage + 32
	int $slot = $roots + 64
	__joss_mem_write_word($storage, 0)
	__joss_mem_write_word($storage + 8, 8)
	__joss_mem_write_word($storage + 16, 0)
	__joss_mem_write_word($storage + 24, 0)
	int $offset = 0
	while ($offset < 64) {
		__joss_mem_write_word($roots + $offset, 0)
		$offset = $offset + 8
	}
	__joss_mem_write_word($slot, $storage + 24)
	__joss_mem_write_word($roots, $slot)
	__joss_mem_write_word($roots + 8, $slot + 8)
	__joss_mem_write_word($roots + 48, $slot)
	__joss_mem_write_word($roots + 56, $slot + 7)
	bool $invalid = __joss_gc_mark_native($storage, 1, $roots, 4, 0, 0)
	int $flagsAfterInvalid = __joss_mem_read_word($storage + 16)
	__joss_mem_write_word($roots, 0)
	__joss_mem_write_word($roots + 8, 0)
	__joss_mem_write_word($roots + 56, $slot + 8)
	bool $valid = __joss_gc_mark_native($storage, 1, $roots, 4, 0, 0)
	int $flagsAfterValid = __joss_mem_read_word($storage + 16)
	int $child = $storage + 104
	__joss_mem_write_word($storage, $child)
	__joss_mem_write_word($storage + 16, 8)
	__joss_mem_write_word($storage + 24, $child + 24)
	__joss_mem_write_word($child, 0)
	__joss_mem_write_word($child + 8, 8)
	__joss_mem_write_word($child + 16, 0)
	__joss_mem_write_word($child + 24, 0)
	bool $leafScanned = __joss_gc_mark_native($storage, 2, $roots, 4, 0, 0)
	int $leafFlags = __joss_mem_read_word($storage + 16)
	int $childFlags = __joss_mem_read_word($child + 16)
	JossOS::freeRaw($storage)
	return !$invalid && $flagsAfterInvalid == 0 && $valid && $flagsAfterValid == 1 && $leafScanned && $leafFlags == 9 && $childFlags == 0
}
print(scanRootRanges())
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/explicit_root_ranges.joss>", src)
	if strings.TrimSpace(stdout) != "true" || stderr != "" {
		t.Fatalf("expected the fourth range to mark its object without following bytes in a leaf, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_RuntimeGCPreservesRegisteredStaticRootsThroughJossScanner(t *testing.T) {
	src := `
public class RootHolder {
	public static array<mixed> $items = []

	public static func seed(): void {
		array<mixed> $child = [98765]
		int $depth = 0
		while ($depth < 64) {
			$child = [$child]
			$depth = $depth + 1
		}
		array_push(RootHolder::$items, $child)
	}

	public static func valid(): bool {
		guard (count(RootHolder::$items) == 1) : { return false }
		mixed $node = RootHolder::$items[0]
		int $depth = 0
		while ($depth < 64) {
			guard (is_array($node)) : { return false }
			$node = $node[0]
			$depth = $depth + 1
		}
		return $node[0] == 98765
	}
}

public func makeRootNoise(): void {
	int $i = 0
	while ($i < 500) {
		array<mixed> $left = []
		array<mixed> $right = []
		array_push($left, $right)
		array_push($right, $left)
		$i = $i + 1
	}
}

RootHolder::seed()
makeRootNoise()
Memory::gcCollect()
(RootHolder::valid()) ? {
	print("JOSS_STATIC_ROOT_OK")
} : {
	print("FAIL_JOSS_STATIC_ROOT")
}
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "joss_static_root", src)
	if strings.Contains(stdout, "FAIL_") || !strings.Contains(stdout, "JOSS_STATIC_ROOT_OK") {
		t.Fatalf("expected JOSS_STATIC_ROOT_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_PureJossBytes(t *testing.T) {
	src := `
public func runBytesProbe(): void {
	var $buf = new JossBytes()
	$buf->writeU16BE(4660)
	$buf->writeU32LE(305419896)
	int $be = $buf->readU16BE(0)
	int $le = $buf->readU32LE(2)
	int $idx = $buf->indexOfByte(52)
	var $sub = $buf->slice(2, 2)
	print($be)
	print($le)
	print($idx)
	print($sub->len())
	print("PURE_BYTES_OK")
}
runBytesProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "pure_joss_bytes", src)
	if !strings.Contains(stdout, "4660") || !strings.Contains(stdout, "305419896") || !strings.Contains(stdout, "1") || !strings.Contains(stdout, "2") || !strings.Contains(stdout, "PURE_BYTES_OK") {
		t.Fatalf("expected 4660, 305419896, 1, 2, PURE_BYTES_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_DeferLIFO(t *testing.T) {
	src := `
public func logStep(string $s): void {
	print($s)
}
public func runDeferProbe(): void {
	defer logStep("DEFER_1")
	defer logStep("DEFER_2")
	print("BODY")
}
runDeferProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "defer_lifo", src)
	iBody := strings.Index(stdout, "BODY")
	i2 := strings.Index(stdout, "DEFER_2")
	i1 := strings.Index(stdout, "DEFER_1")
	if iBody < 0 || i2 < 0 || i1 < 0 || !(iBody < i2 && i2 < i1) {
		t.Fatalf("expected BODY -> DEFER_2 -> DEFER_1, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_DeferOnEarlyReturn(t *testing.T) {
	const source = `
public func branched(int $path): int {
    ($path == 0) ? { return 0 }
    int $value = 10
    defer { print($value) }
    ($path == 1) ? { return 1 }
    ($path == 2) ? {
        int $branch = 20
        defer { print($branch) }
    }
    $value = 11
    return $path == 2 ? 2 : 3
}

public func repeated(): int {
    int $i = 0
    while ($i < 3) {
        ($i == 2) ? { return 4 }
        defer { print("first") }
        defer { print("second") }
        $i++
    }
    return 5
}

public func tryReturn(bool $fail): int {
    defer { print("outside") }
    try {
        defer { print("try") }
        ($fail) ? { throw "fixture" }
        return 6
    } catch ($error) {
        defer { print("catch") }
        return 7
    }
}

public func nested(): int {
    defer { print("parent") }
    var $child = func(): int {
        defer { print("child") }
        return 8
    }
    return $child()
}

print(branched(0))
print(branched(1))
print(branched(2))
print(branched(3))
print(repeated())
print(tryReturn(false))
print(tryReturn(true))
print(nested())
`
	const want = "0\n10\n1\n20\n11\n2\n11\n3\nsecond\nfirst\nsecond\nfirst\n4\ntry\noutside\n6\ncatch\ntry\noutside\n7\nchild\nparent\n8"
	dir := t.TempDir()
	file := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(file, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	assertOutput := func(mode string, cmd *exec.Cmd) {
		t.Helper()
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if got := strings.TrimSpace(strings.ReplaceAll(string(out), "\r\n", "\n")); err != nil || got != want {
			t.Fatalf("%s: output %q, error %v, want %q", mode, got, err, want)
		}
	}
	assertOutput("JIT", exec.CommandContext(ctx, wbBuildJossCLI(t), "run", file))
	binary, output, err := wbBuildWithCLI(t, dir, file, "defer_return", "native")
	if err != nil {
		t.Fatalf("AOT: %v\n%s", err, output)
	}
	assertOutput("AOT", exec.CommandContext(ctx, binary))
}

func TestNative_PureJossStringBuilderAndDbWire(t *testing.T) {
	src := `
public func runWireProbe(): void {
	var $sb = new JossStringBuilder()
	$sb->append("SELECT ")
	$sb->append("1")
	print($sb->toString())
	var $pkt = JossDbWire::encodePgQuery("SELECT 1")
	print($pkt->readU8(0))
	print($pkt->readU32BE(1))
	guard ($pkt->len() == 14 && $pkt->readU8(5) == 83 && $pkt->readU8(12) == 49 && $pkt->readU8(13) == 0) : {
		throw "PostgreSQL query frame is incomplete"
	}
	var $startup = JossDbWire::encodePgStartup("ada", "lab")
	guard ($startup->len() == 31 && $startup->readU32BE(0) == 31 && $startup->readU32BE(4) == 196608) : {
		throw "PostgreSQL startup header is incorrect"
	}
	guard ($startup->readU8(13) == 97 && $startup->readU8(17) == 100 && $startup->readU8(26) == 108 && $startup->readU8(30) == 0) : {
		throw "PostgreSQL startup parameters are incomplete"
	}
	print("WIRE_OK")
}
runWireProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "pure_joss_wire", src)
	if !strings.Contains(stdout, "SELECT 1") || !strings.Contains(stdout, "81") || !strings.Contains(stdout, "13") || !strings.Contains(stdout, "WIRE_OK") {
		t.Fatalf("expected SELECT 1, 81, 13, WIRE_OK, got stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_PureJossWebBuiltinsAndConsole(t *testing.T) {
	src := `
public func runWebBuiltinsProbe(): void {
	print(html_escape("<b>\"a&b\"</b>"))
	print(rawurlencode("hello world/a+b"))
	print(rawurlencode("café/🍓"))
	mixed $urlText = "mañana +"
	print(urlencode($urlText))
	print(urldecode("hello+world%2Fa%2Bb"))
	print(rawurldecode("caf%C3%A9%2F%F0%9F%8D%93"))
	print(urldecode("mañana+%2B"))
	print(chr(65))
	print(trim("  hi  "))
	mixed $trimmed = "\x0b\x0ccaso\x0c\x0b"
	print("[" . trim($trimmed) . "]")
	print("[" . trim("|| café ||", "|") . "]")
	print(strtolower("AbC"))
	print(strtoupper("xYz"))
	mixed $mixedCase = "MiXeD"
	print(strtolower($mixedCase))
	print(strtoupper($mixedCase))
	print(Console::green("OK"))
	print(is_numeric(" -1.25E+3 ") ? "EXP_OK" : "EXP_FAIL")
	print(is_numeric("1e-") ? "EXP_FAIL" : "INVALID_OK")
	print("BUILTINS_OK")
}
runWebBuiltinsProbe()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "pure_joss_web_builtins", src)
	if !strings.Contains(stdout, "&lt;b&gt;&quot;a&amp;b&quot;&lt;/b&gt;") ||
		!strings.Contains(stdout, "hello%20world%2Fa%2Bb") ||
		!strings.Contains(stdout, "caf%C3%A9%2F%F0%9F%8D%93") ||
		!strings.Contains(stdout, "ma%C3%B1ana%20%2B") ||
		!strings.Contains(stdout, "hello world/a+b") ||
		!strings.Contains(stdout, "café/🍓") ||
		!strings.Contains(stdout, "mañana +") ||
		!strings.Contains(stdout, "A") ||
		!strings.Contains(stdout, "hi") ||
		!strings.Contains(stdout, "[caso]") ||
		!strings.Contains(stdout, "[ café ]") ||
		!strings.Contains(stdout, "abc") ||
		!strings.Contains(stdout, "XYZ") ||
		!strings.Contains(stdout, "mixed") ||
		!strings.Contains(stdout, "MIXED") ||
		!strings.Contains(stdout, "\x1b[32mOK\x1b[0m") ||
		!strings.Contains(stdout, "EXP_OK") || !strings.Contains(stdout, "INVALID_OK") ||
		!strings.Contains(stdout, "BUILTINS_OK") {
		t.Fatalf("unexpected web builtins/console output: stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNative_CollectionLengthAndAppendAliases(t *testing.T) {
	source := `
array<int> $numbers = [10];
$numbers = append($numbers, 20);
array $values = ["one"];
$values = append($values, 2);
mixed $bag = {"first": 1, "second": 2};
int $sum = 0;
foreach ($numbers as $item) {
	$sum = $sum + $item;
}
print(len($numbers));
print(len($values));
print(len($bag));
print($sum);
print($values[1]);
array<string> $words = ["first", "last"];
print(end($words));
print(len($words));
print(end($values));
print(end([]) == null ? "empty" : "unexpected");
print(in_array("last", $words) ? "text" : "missing");
print(in_array(20, $numbers) ? "int" : "missing");
print(in_array("2", $values) ? "mixed" : "missing");
mixed $wrapped = $words;
print(in_array("first", $wrapped) ? "wrapped" : "missing");
print(in_array("absent", $wrapped) ? "unexpected" : "absent");
array<float> $fractions = [1.25, 2.5];
print(in_array(2.5, $fractions) ? "float" : "missing");
array<bool> $flags = [true, false];
print(in_array(true, $flags) ? "bool" : "missing");
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "collection_aliases", source)
	if got := strings.Fields(stdout); strings.Join(got, " ") != "2 2 2 30 2 last 2 2 empty text int mixed wrapped absent float bool" || stderr != "" {
		t.Fatalf("collection aliases output=%q stderr=%q", stdout, stderr)
	}
}

func TestNativeHeapAllocSiteTaggingAndSignSafety(t *testing.T) {
	const source = `
public func clobberSiteStack(): int {
	int $acc = 0
	int $i = 0
	while ($i < 2048) {
		$acc = $acc + $i
		$i = $i + 1
	}
	return $acc
}

public func allocateAndDropTaggedGarbage(): void {
	int $i = 0
	while ($i < 64) {
		int $dead = __joss_gc_alloc(64)
		int $site = ($i % 2 == 0) ? 65535 : 32768
		int $tagged = __joss_mem_tag_site($dead, $site)
		guard ($tagged == $dead) : { throw "tag returned wrong pointer" }
		$i = $i + 1
	}
}

public func verifyAllocSiteTagging(): void {
	// 1. Live slab allocations tagged with siteId = 1 and siteId = 65535 (bit 63 set).
	int $liveOne = __joss_gc_alloc(64)
	int $liveMax = __joss_gc_alloc(64)
	int $leaf = __joss_alloc_leaf_bytes(32)
	guard ($liveOne != 0 && $liveMax != 0 && $leaf != 0) : { throw "gc alloc failed" }
	__joss_mem_write_word($liveOne, 111111)
	__joss_mem_write_word($liveMax, 222222)

	// Invalid pointers and out-of-range siteIds must be safe no-ops.
	guard (__joss_mem_tag_site(0, 1) == 0) : { throw "null ptr guard failed" }
	guard (__joss_mem_tag_site(4096, 1) == 4096) : { throw "low ptr guard failed" }
	guard (__joss_mem_tag_site($liveOne + 1, 1) == $liveOne + 1) : { throw "unaligned ptr guard failed" }
	guard (__joss_mem_tag_site($liveOne, 0) == $liveOne) : { throw "siteId 0 guard failed" }
	guard (__joss_mem_tag_site($liveOne, 65536) == $liveOne) : { throw "siteId 65536 guard failed" }
	guard (__joss_bit_and(__joss_mem_read_word($liveOne - 8) >> 48, 65535) == 0) : { throw "unexpected tag after invalid calls" }

	guard (__joss_mem_tag_site($liveOne, 1) == $liveOne) : { throw "tag 1 failed" }
	guard (__joss_mem_tag_site($liveMax, 65535) == $liveMax) : { throw "tag 65535 failed" }
	guard (__joss_mem_tag_site($leaf, 65535) == $leaf) : { throw "tag leaf 65535 failed" }
	// Write-once: existing non-zero siteId must not be overwritten.
	guard (__joss_mem_tag_site($liveOne, 99) == $liveOne) : { throw "write-once 1 failed" }
	guard (__joss_mem_tag_site($liveMax, 7) == $liveMax) : { throw "write-once 65535 failed" }

	int $flagsOne = __joss_mem_read_word($liveOne - 8)
	int $flagsMax = __joss_mem_read_word($liveMax - 8)
	int $flagsLeaf = __joss_mem_read_word($leaf - 8)
	guard (__joss_bit_and($flagsOne >> 48, 65535) == 1) : { throw "roundtrip siteId 1 failed" }
	guard (__joss_bit_and($flagsMax >> 48, 65535) == 65535) : { throw "roundtrip siteId 65535 failed" }
	guard (__joss_bit_and($flagsLeaf >> 48, 65535) == 65535 && __joss_bit_and($flagsLeaf, 8) == 8) : { throw "leaf bit or tag lost" }
	guard ($flagsMax < 0) : { throw "expected bit 63 sign bit set for siteId 65535" }
	int $distBefore = __joss_bit_and($flagsMax >> 8, 1048575)
	guard ($distBefore > 0 && $distBefore < 262144) : { throw "invalid slab distance before GC" }

	// 2. Sweep unreachable bit-63-tagged objects and preserve live ones.
	allocateAndDropTaggedGarbage()
	clobberSiteStack()
	int $freed = Memory::gcCollect()
	guard ($freed >= 32) : { throw "expected tagged garbage to be swept" }

	int $flagsOneAfter = __joss_mem_read_word($liveOne - 8)
	int $flagsMaxAfter = __joss_mem_read_word($liveMax - 8)
	int $distAfter = __joss_bit_and($flagsMaxAfter >> 8, 1048575)
	guard (__joss_mem_read_word($liveOne) == 111111 && __joss_mem_read_word($liveMax) == 222222) : { throw "live payload corrupted" }
	guard (__joss_bit_and($flagsOneAfter >> 48, 65535) == 1) : { throw "siteId 1 lost across GC" }
	guard (__joss_bit_and($flagsMaxAfter >> 48, 65535) == 65535) : { throw "siteId 65535 lost across GC" }
	guard ($distAfter == $distBefore) : { throw "slab distance corrupted across GC" }
	guard (__joss_bit_and($flagsMaxAfter, 1) == 0) : { throw "mark bit not cleared after sweep" }

	// Re-allocate from swept slab free list; recycled header must clear old siteId.
	int $reused = __joss_gc_alloc(64)
	guard ($reused != 0) : { throw "reused alloc failed" }
	guard (__joss_bit_and(__joss_mem_read_word($reused - 8) >> 48, 65535) == 0) : { throw "recycled block retained old siteId" }
	guard (__joss_mem_tag_site($reused, 40000) == $reused) : { throw "tag reused block failed" }
	guard (__joss_bit_and(__joss_mem_read_word($reused - 8) >> 48, 65535) == 40000) : { throw "roundtrip reused siteId failed" }

	// 3. Request arena active: __joss_mem_tag_site is a no-op; __joss_mem_tag_gc_site still tags GC objects.
	joss_req_arena_begin()
	string $arenaPayload = str_repeat("Z", 48)
	int $arenaPtr = joss_storage_base($arenaPayload)
	int $arenaHeaderBefore = __joss_mem_read_word($arenaPtr - 8)
	guard (__joss_mem_tag_site($arenaPtr, 42) == $arenaPtr) : { throw "arena tag_site return mismatch" }
	guard (__joss_mem_read_word($arenaPtr - 8) == $arenaHeaderBefore) : { throw "arena header mutated by __joss_mem_tag_site" }
	int $untouched = __joss_gc_alloc(64)
	guard (__joss_mem_tag_site($untouched, 55) == $untouched) : { throw "gc ptr tag_site should be no-op during arena" }
	guard (__joss_bit_and(__joss_mem_read_word($untouched - 8) >> 48, 65535) == 0) : { throw "tag_site tagged while arena active" }
	guard (__joss_mem_tag_gc_site($untouched, 32768) == $untouched) : { throw "tag_gc_site failed during arena" }
	guard (__joss_bit_and(__joss_mem_read_word($untouched - 8) >> 48, 65535) == 32768) : { throw "tag_gc_site roundtrip failed" }
	joss_req_arena_reset()

	guard (Memory::gcCollect() >= 0) : { throw "post-arena gcCollect failed" }
	guard (__joss_bit_and(__joss_mem_read_word($untouched - 8) >> 48, 65535) == 32768) : { throw "tag_gc_site lost after GC" }
	print("ALLOC_SITE_TAG_OK")
}
verifyAllocSiteTagging()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/alloc_site_probe.joss>", source)
	if strings.TrimSpace(stdout) != "ALLOC_SITE_TAG_OK" || stderr != "" {
		t.Fatalf("alloc site tagging probe failed: stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNativeManagedHeapTopSites(t *testing.T) {
	const source = `
public func clobberTopSitesStack(): int {
	int $acc = 0
	int $i = 0
	while ($i < 2048) {
		$acc = $acc + $i
		$i = $i + 1
	}
	return $acc
}

public func dropGarbageSiteNine(): void {
	int $i = 0
	while ($i < 32) {
		int $dead = __joss_gc_alloc(64)
		__joss_mem_tag_site($dead, 9)
		$i = $i + 1
	}
}

public func countDistinctSlabsInChain(int $head): int {
	array<int> $seen = []
	int $cur = $head
	while ($cur != 0) {
		int $flags = __joss_mem_read_word($cur - 8)
		int $dist = __joss_bit_and($flags >> 8, 1048575)
		int $slab = ($cur - 24) + $dist
		bool $found = false
		int $j = 0
		int $n = count($seen)
		while ($j < $n) {
			(intval($seen[$j]) == $slab) ? {
				$found = true
				break
			}
			$j = $j + 1
		}
		(!$found) ? {
			$seen[] = $slab
		}
		$cur = __joss_mem_read_word($cur)
	}
	return count($seen)
}

public func verifyTopSites(): void {
	// Invalid arguments must safely return empty.
	guard (count(__joss_managed_heap_top_sites(0, 5)) == 0) : { throw "maxSiteId 0 should return empty" }
	guard (count(__joss_managed_heap_top_sites(64, 0)) == 0) : { throw "limit 0 should return empty" }

	// Tagged garbage must disappear once swept.
	dropGarbageSiteNine()
	clobberTopSitesStack()
	Memory::gcCollect()
	array<int> $empty = __joss_managed_heap_top_sites(64, 5)
	guard (count($empty) == 0) : { throw "swept garbage site still reported" }

	// Keep live GC chains for site 1 (3 x 64 B), site 7 (1 x 64 B), and site 42 (70 x 4096 B across >= 2 slabs).
	int $head1 = 0
	int $i1 = 0
	while ($i1 < 3) {
		int $p1 = __joss_gc_alloc(64)
		guard ($p1 != 0) : { throw "alloc site 1 failed" }
		__joss_mem_write_word($p1, $head1)
		__joss_mem_tag_site($p1, 1)
		$head1 = $p1
		$i1 = $i1 + 1
	}

	int $head7 = __joss_gc_alloc(64)
	guard ($head7 != 0) : { throw "alloc site 7 failed" }
	__joss_mem_write_word($head7, 0)
	__joss_mem_tag_site($head7, 7)

	int $head42 = 0
	int $i42 = 0
	while ($i42 < 70) {
		int $p42 = __joss_gc_alloc(4096)
		guard ($p42 != 0) : { throw "alloc site 42 failed" }
		__joss_mem_write_word($p42, $head42)
		__joss_mem_tag_site($p42, 42)
		$head42 = $p42
		$i42 = $i42 + 1
	}

	// Verify survival across GC as well.
	Memory::gcCollect()

	int $expectedSlabs1 = countDistinctSlabsInChain($head1)
	int $expectedSlabs42 = countDistinctSlabsInChain($head42)
	guard ($expectedSlabs1 >= 1 && $expectedSlabs42 >= 2) : { throw "expected site 42 to pin at least 2 slabs" }

	// Limit=1 returns only the heaviest site (42).
	array<int> $top1 = __joss_managed_heap_top_sites(64, 1)
	guard (count($top1) == 4) : { throw "top1 length mismatch" }
	guard (intval($top1[0]) == 42 && intval($top1[1]) == 70 && intval($top1[2]) == 286720 && intval($top1[3]) == $expectedSlabs42) : {
		throw "top1 site 42 metrics mismatch"
	}

	// Limit=5 returns 42, 1, 7 in descending liveBytes order.
	array<int> $top5 = __joss_managed_heap_top_sites(64, 5)
	guard (count($top5) == 12) : { throw "top5 expected 3 sites (12 ints)" }
	guard (intval($top5[0]) == 42 && intval($top5[1]) == 70 && intval($top5[2]) == 286720 && intval($top5[3]) == $expectedSlabs42) : {
		throw "top5[0] site 42 mismatch"
	}
	guard (intval($top5[4]) == 1 && intval($top5[5]) == 3 && intval($top5[6]) == 192 && intval($top5[7]) == $expectedSlabs1) : {
		throw "top5[1] site 1 mismatch"
	}
	guard (intval($top5[8]) == 7 && intval($top5[9]) == 1 && intval($top5[10]) == 64 && intval($top5[11]) == 1) : {
		throw "top5[2] site 7 mismatch"
	}

	string $formatted = JossMemDiagnostics::formatTopSites(5)
	guard (strpos($formatted, "site#42 (70 objs, 280 KiB,") !== false && strpos($formatted, "site#1 (3 objs, 0 KiB,") !== false) : {
		throw "formatted top sites mismatch: " . $formatted
	}

	// Keep chains live until after assertions.
	guard ($head1 != 0 && $head7 != 0 && $head42 != 0) : { throw "chains cleared" }
	print("TOP_SITES_OK")
}
verifyTopSites()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/top_sites_probe.joss>", source)
	if strings.TrimSpace(stdout) != "TOP_SITES_OK" || stderr != "" {
		t.Fatalf("top sites probe failed: stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestNativeWatchdogReportsExactAllocSite(t *testing.T) {
	source := `
public func allocateLeakingBoxes(): array<array<int>> {
	array<array<int>> $items = []
	int $i = 0
	while ($i < 16) {
		$items[] = [$i, $i + 1, $i + 2]
		$i = $i + 1
	}
	return $items
}

public func verifyExactAllocSite(): void {
	array<array<int>> $retained = allocateLeakingBoxes()
	guard (count($retained) == 16) : { throw "unexpected retained count" }
	Memory::gcCollect()
	string $report = JossMemDiagnostics::formatTopSites(5)
	guard (strpos($report, "exact_alloc_site_probe.joss:") !== false) : {
		throw "missing file:line in report: " . $report
	}
	guard (strpos($report, "allocateLeakingBoxes") !== false) : {
		throw "missing function name in report: " . $report
	}
	print("EXACT_SITE_OK")
}
verifyExactAllocSite()
`
	stdout, stderr := compileAndRunNativeMemoryProbe(t, "<std/mem/exact_alloc_site_probe.joss>", source)
	if strings.TrimSpace(stdout) != "EXACT_SITE_OK" || stderr != "" {
		t.Fatalf("exact alloc site probe failed: stdout=%q stderr=%q", stdout, stderr)
	}
}
