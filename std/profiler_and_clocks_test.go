package std_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jossecurity/joss/pkg/formatter"
	"github.com/jossecurity/joss/std"
)

func TestPhase1A_ProfilerABIAndBoundsContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("system", "profiler.joss"))
	if err != nil {
		t.Fatalf("read std/system/profiler.joss: %v", err)
	}
	src := string(raw)

	normalized := strings.ReplaceAll(src, ") : ", "): ")
	for _, sig := range []string{
		"public func __joss_prof_init(int $siteCount): void",
		"public func __joss_prof_register_site(int $siteID, string $funcName, string $file, int $line, int $parentSiteID): void",
		"public func __joss_prof_enter(int $siteID): void",
		"public func __joss_prof_exit(int $siteID): void",
		"public func __joss_prof_flush(): void",
		"public func __joss_prof_record_request(string $method, string $route, int $wallUs, int $cpuUs, int $netReadUs, int $netWriteUs, int $tlsHandshakeUs, int $tlsRecordUs, int $sqlUs, int $gcRuns, int $gcPauseNs, int $allocBytes): void",
		"public func __joss_prof_is_enabled(): bool",
	} {
		if !strings.Contains(normalized, sig) {
			t.Errorf("std/system/profiler.joss missing required ABI signature: %s", sig)
		}
	}

	for _, bound := range []string{"4096", "1024", "joss_memory_gc_stat_raw(2)", "joss_memory_gc_stat_raw(6)", "JOSS_PROFILE_OUT", "defer fn_Mutex_unlock(", "defer joss_req_arena_resume("} {
		if !strings.Contains(src, bound) {
			t.Errorf("std/system/profiler.joss missing required marker %q", bound)
		}
	}

	for _, forbidden := range []string{"unsafe {", "explicit ", "extern ", "map<", "map $"} {
		if strings.Contains(src, forbidden) {
			t.Errorf("std/system/profiler.joss must not contain %q", forbidden)
		}
	}

	enterBody, rest, ok := strings.Cut(src, "public static func enter(")
	if !ok {
		t.Fatal("missing JossProfiler::enter")
	}
	_ = enterBody
	enterOnly, exitAndRest, ok := strings.Cut(rest, "public static func exit(")
	if !ok {
		t.Fatal("missing JossProfiler::exit")
	}
	exitOnly, _, ok := strings.Cut(exitAndRest, "private static func stripRouteQuery(")
	if !ok {
		t.Fatal("missing JossProfiler::stripRouteQuery")
	}
	for _, pair := range []struct {
		name, body string
	}{
		{"enter", enterOnly},
		{"exit", exitOnly},
	} {
		for _, alloc := range []string{"allocRaw(", "freeRaw(", "__joss_os_alloc_pages(", "__joss_os_free_pages(", "new "} {
			if strings.Contains(pair.body, alloc) {
				t.Errorf("JossProfiler::%s must not allocate on the hot path (found %q)", pair.name, alloc)
			}
		}
	}
}

func TestPhase1A_ZeroAllocClocksAndServerGatingContract(t *testing.T) {
	read := func(parts ...string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(parts...))
		if err != nil {
			t.Fatalf("read %s: %v", filepath.Join(parts...), err)
		}
		return string(b)
	}

	cpuPosix := read("sys", "cpu.posix.joss")
	cpuPosixNorm := strings.ReplaceAll(cpuPosix, ") : ", "): ")
	if strings.Contains(cpuPosix, "JossOS::freeRaw(") {
		t.Errorf("std/sys/cpu.posix.joss must reuse its scratch buffer instead of freeing per call")
	}
	for _, required := range []string{"__joss_clock_monotonic_ns(): int", "__joss_clock_thread_cpu_ns(): int", "fn_Mutex_lock(", "defer fn_Mutex_unlock("} {
		if !strings.Contains(cpuPosixNorm, required) {
			t.Errorf("std/sys/cpu.posix.joss missing %q", required)
		}
	}

	cpuWin := read("sys", "cpu.windows.joss")
	cpuWinNorm := strings.ReplaceAll(cpuWin, ") : ", "): ")
	if strings.Contains(cpuWin, "JossOS::freeRaw(") {
		t.Errorf("std/sys/cpu.windows.joss must reuse its scratch buffer instead of freeing per call")
	}
	for _, required := range []string{"GetThreadTimes", "QueryPerformanceCounter", "QueryPerformanceFrequency", "__joss_clock_monotonic_ns(): int", "__joss_clock_thread_cpu_ns(): int", "__joss_worker_context_get("} {
		if !strings.Contains(cpuWinNorm, required) {
			t.Errorf("std/sys/cpu.windows.joss missing %q", required)
		}
	}
	if strings.Contains(cpuWin, "fn_Mutex_lock(") {
		t.Errorf("std/sys/cpu.windows.joss must stay lock-free via per-thread TLS scratch")
	}

	posixClock := read("date", "posix_clock.joss")
	if strings.Contains(posixClock, "static ") || strings.Contains(posixClock, "pthread_mutex_") {
		t.Errorf("std/date/posix_clock.joss must remain stateless for closed runtime groups and EmitClockOwners")
	}
	_, timeBody, ok := strings.Cut(posixClock, "private func __joss_posix_time(")
	if !ok {
		t.Fatal("missing __joss_posix_time")
	}
	timeBody, instantBody, ok := strings.Cut(timeBody, "private func __joss_posix_instant(")
	if !ok {
		t.Fatal("missing __joss_posix_instant")
	}
	if !strings.Contains(timeBody, "time(0)") || strings.Contains(timeBody, "__joss_os_alloc_pages(") || strings.Contains(instantBody, "JossPosixClockState") {
		t.Errorf("__joss_posix_time must use time(0) without page allocation and posix_clock.joss must stay stateless")
	}

	server := read("http", "server.joss")
	_, reqBody, ok := strings.Cut(server, "private static func readHttpRequest(")
	if !ok {
		t.Fatal("missing HttpServer::readHttpRequest")
	}
	reqBody, _, ok = strings.Cut(reqBody, "public static func handle(")
	if !ok {
		t.Fatal("unterminated HttpServer::readHttpRequest")
	}
	for _, marker := range []string{"bool $collect = $verbose || $prof", "($collect) ? {", "($verbose) ? {", "($prof) ? {", "__joss_prof_record_request("} {
		if !strings.Contains(reqBody, marker) {
			t.Errorf("HttpServer::readHttpRequest missing gating marker %q", marker)
		}
	}

	// Verify canonical formatting on every file touched or added in Phase 1A.
	touched := []string{
		filepath.Join("sys", "cpu.linux-amd64.joss"),
		filepath.Join("sys", "cpu.linux-arm64.joss"),
		filepath.Join("sys", "cpu.linux.joss"),
		filepath.Join("sys", "cpu.darwin.joss"),
		filepath.Join("sys", "cpu.posix.joss"),
		filepath.Join("sys", "cpu.windows.joss"),
		filepath.Join("sys", "gc_probe.windows.joss"),
		filepath.Join("date", "posix_clock.joss"),
		filepath.Join("system", "profiler.joss"),
		filepath.Join("system", "cpu.joss"),
		filepath.Join("database", "db_native.joss"),
		filepath.Join("net", "socket_tls_pure.joss"),
		filepath.Join("http", "server.joss"),
	}
	for _, rel := range touched {
		src := read(rel)
		formatted, err := formatter.FormatSource(src)
		if err != nil {
			t.Errorf("formatter error on std/%s: %v", filepath.ToSlash(rel), err)
			continue
		}
		if formatted != src {
			t.Errorf("std/%s is not canonically formatted", filepath.ToSlash(rel))
		}
	}

	// Ensure std/authority.go keeps system/profiler.joss authorized.
	found := false
	for _, u := range std.GetStdlibUnitsForTarget("linux", "amd64") {
		if u.Path == "<std/system/profiler.joss>" {
			found = true
			if !u.Authority.AllowsRaw(u.Path, u.Program) {
				t.Errorf("std/system/profiler.joss must have AllowsRaw authority")
			}
		}
	}
	if !found {
		t.Error("std/system/profiler.joss not found in GetStdlibUnitsForTarget")
	}
}
