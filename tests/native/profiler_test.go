package native_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type profSummary struct {
	Type             string `json:"type"`
	MaxSites         int    `json:"max_sites"`
	StackDepth       int    `json:"stack_depth"`
	MaxRequests      int    `json:"max_requests"`
	SiteOverflow     int    `json:"site_overflow"`
	StackOverflow    int    `json:"stack_overflow"`
	ThreadOverflow   int    `json:"thread_overflow"`
	StackMismatch    int    `json:"stack_mismatch"`
	RequestOverflow  int    `json:"request_overflow"`
	ActiveSites      int    `json:"active_sites"`
	RecordedRequests int    `json:"recorded_requests"`
}

type profSite struct {
	Type         string `json:"type"`
	SiteID       int    `json:"site_id"`
	Func         string `json:"func"`
	File         string `json:"file"`
	Line         int    `json:"line"`
	ParentSiteID int    `json:"parent_site_id"`
	Calls        int64  `json:"calls"`
	SelfWallNs   int64  `json:"self_wall_ns"`
	InclWallNs   int64  `json:"incl_wall_ns"`
	SelfCPUNs    int64  `json:"self_cpu_ns"`
	InclCPUNs    int64  `json:"incl_cpu_ns"`
	WaitNs       int64  `json:"wait_ns"`
	AllocCount   int64  `json:"alloc_count"`
	AllocBytes   int64  `json:"alloc_bytes"`
}

type profRequest struct {
	Type           string `json:"type"`
	Method         string `json:"method"`
	Route          string `json:"route"`
	WallUs         *int64 `json:"wall_us"`
	CPUUs          *int64 `json:"cpu_us"`
	NetReadUs      *int64 `json:"net_read_us"`
	NetWriteUs     *int64 `json:"net_write_us"`
	TLSHandshakeUs *int64 `json:"tls_handshake_us"`
	TLSRecordUs    *int64 `json:"tls_record_us"`
	SQLUs          *int64 `json:"sql_us"`
	GCRuns         *int64 `json:"gc_runs"`
	GCPauseNs      *int64 `json:"gc_pause_ns"`
	AllocBytes     *int64 `json:"alloc_bytes"`
}

type parsedProfile struct {
	raw      string
	summary  *profSummary
	sites    []profSite
	requests []profRequest
}

func parseProfileJSONL(t *testing.T, path string) parsedProfile {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read profile %s: %v", path, err)
	}
	var out parsedProfile
	out.raw = string(data)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var header struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(line), &header); err != nil {
			t.Fatalf("invalid profile JSON line %q: %v", line, err)
		}
		switch header.Type {
		case "summary":
			var s profSummary
			if err := json.Unmarshal([]byte(line), &s); err != nil {
				t.Fatalf("decode summary %q: %v", line, err)
			}
			out.summary = &s
		case "site":
			var s profSite
			if err := json.Unmarshal([]byte(line), &s); err != nil {
				t.Fatalf("decode site %q: %v", line, err)
			}
			out.sites = append(out.sites, s)
		case "request":
			var r profRequest
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				t.Fatalf("decode request %q: %v", line, err)
			}
			out.requests = append(out.requests, r)
		default:
			t.Fatalf("unexpected profile entry type %q in line %q", header.Type, line)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan profile %s: %v", path, err)
	}
	if out.summary == nil {
		t.Fatalf("profile %s missing summary record:\n%s", path, out.raw)
	}
	return out
}

func findSite(sites []profSite, name string) (profSite, bool) {
	for _, s := range sites {
		if s.Func == name {
			return s, true
		}
	}
	return profSite{}, false
}

func findInlinedSite(sites []profSite, name string) (profSite, bool) {
	for _, s := range sites {
		if s.Func == name && s.ParentSiteID >= 0 {
			return s, true
		}
	}
	return profSite{}, false
}

func findSiteByID(sites []profSite, id int) (profSite, bool) {
	for _, s := range sites {
		if s.SiteID == id {
			return s, true
		}
	}
	return profSite{}, false
}

func runCLIWithStreams(t *testing.T, workDir string, env []string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = workDir
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("command %v timed out\nstdout:\n%s\nstderr:\n%s", args, stdout.String(), stderr.String())
	}
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("run %v: %v\nstdout:\n%s\nstderr:\n%s", args, err, stdout.String(), stderr.String())
		}
	}
	return strings.ReplaceAll(stdout.String(), "\r\n", "\n"), strings.ReplaceAll(stderr.String(), "\r\n", "\n"), code
}

func TestNativeProfiler_CPUWaitInlineAllocAndParity(t *testing.T) {
	dir := t.TempDir()
	const src = `
private func inline_mix(int $x, int $y): int {
    return $x * 31 + $y
}

public func pure_arith(int $n): int {
    int $s = 1
    int $i = 0
    while ($i < $n) {
        $s = ($s * 48271 + $i) % 2147483647
        $i++
    }
    return $s
}

public func cpu_work(int $n): int {
    int $s = 7
    int $i = 0
    while ($i < $n) {
        $s = inline_mix($s, $i)
        $i++
    }
    return $s
}

public func wait_work(): int {
    usleep(40000)
    return 42
}

public func alloc_work(int $n): int {
    int $total = 0
    int $i = 0
    while ($i < $n) {
        array<int> $arr = [$i, $i + 1, $i + 2, $i + 3, $i + 4, $i + 5, $i + 6, $i + 7]
        $total = $total + $arr[0] + count($arr)
        $i++
    }
    return $total
}

public func throw_helper(int $flag): int {
    ($flag == 1) ? {
        throw "expected_prof_err"
    }
    return $flag
}

int $a = 0
$a = $a + pure_arith(50000)
$a = $a + pure_arith(50000)
$a = $a + pure_arith(50000)
int $c = cpu_work(20000)
int $w = wait_work()
int $m = alloc_work(200)
$m = $m + alloc_work(200)
int $caught = 0
try {
    throw_helper(1)
} catch ($err) {
    $caught = 1
}
print($a)
print($c)
print($w)
print($m)
print($caught)
`
	srcPath := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(srcPath, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}

	jossBin := wbBuildJossCLI(t)
	exeOff, buildOffLog, err := wbBuildWithCLI(t, dir, "main.joss", "prof_off", "native")
	if err != nil {
		t.Fatalf("unprofiled build failed: %v\n%s", err, buildOffLog)
	}
	exeOn, buildOnLog, err := wbBuildWithCLI(t, dir, "main.joss", "prof_on", "native", "--profile")
	if err != nil {
		t.Fatalf("profiled build failed: %v\n%s", err, buildOnLog)
	}

	// (f) Disabled path: clean stdout/stderr, zero profiler output.
	offStdout, offStderr, offCode := runCLIWithStreams(t, dir, []string{"JOSS_PROFILE=0"}, exeOff)
	if offCode != 0 || offStderr != "" {
		t.Fatalf("disabled AOT run failed: code=%d stderr=%q stdout=%q", offCode, offStderr, offStdout)
	}
	if strings.Contains(offStdout, "__joss_prof_") || strings.Contains(offStderr, "__joss_prof_") {
		t.Fatalf("disabled AOT emitted profiler markers:\nstdout=%q\nstderr=%q", offStdout, offStderr)
	}
	jitOffOut, jitOffErr, jitOffCode := runCLIWithStreams(t, dir, []string{"JOSS_PROFILE=0"}, jossBin, "run", "--no-watch", "main.joss")
	if jitOffCode != 0 || jitOffErr != "" || jitOffOut != offStdout {
		t.Fatalf("disabled JIT/AOT mismatch: jit=(%d,%q,%q) aot=(%d,%q,%q)", jitOffCode, jitOffErr, jitOffOut, offCode, offStderr, offStdout)
	}

	// Profiled AOT run.
	aotProfPath := filepath.Join(dir, "aot.jsonl")
	aotStdout, aotStderr, aotCode := runCLIWithStreams(t, dir, []string{"JOSS_PROFILE=1", "JOSS_PROFILE_OUT=" + aotProfPath}, exeOn)
	if aotCode != 0 || aotStderr != "" {
		t.Fatalf("profiled AOT failed: code=%d stderr=%q stdout=%q", aotCode, aotStderr, aotStdout)
	}
	if aotStdout != offStdout {
		t.Fatalf("profiled AOT changed user stdout:\nwant=%q\ngot =%q", offStdout, aotStdout)
	}

	// (e) Profiled JIT run and parity comparison.
	jitProfPath := filepath.Join(dir, "jit.jsonl")
	jitStdout, jitStderr, jitCode := runCLIWithStreams(t, dir, nil, jossBin, "run", "--no-watch", "--profile="+jitProfPath, "main.joss")
	if jitCode != 0 || jitStderr != "" {
		t.Fatalf("profiled JIT failed: code=%d stderr=%q stdout=%q", jitCode, jitStderr, jitStdout)
	}
	if jitStdout != aotStdout {
		t.Fatalf("JIT/AOT stdout mismatch:\njit=%q\naot=%q", jitStdout, aotStdout)
	}

	aotProf := parseProfileJSONL(t, aotProfPath)
	jitProf := parseProfileJSONL(t, jitProfPath)

	for label, p := range map[string]parsedProfile{"AOT": aotProf, "JIT": jitProf} {
		if p.summary.SiteOverflow != 0 || p.summary.StackOverflow != 0 || p.summary.ThreadOverflow != 0 ||
			p.summary.StackMismatch != 0 || p.summary.RequestOverflow != 0 {
			t.Fatalf("%s profile reported overflow/mismatch: %+v", label, *p.summary)
		}

		// (a) CPU-bound vs wait separation.
		cpuSite, ok := findSite(p.sites, "cpu_work")
		if !ok {
			t.Fatalf("%s missing cpu_work site:\n%s", label, p.raw)
		}
		waitSite, ok := findSite(p.sites, "wait_work")
		if !ok {
			t.Fatalf("%s missing wait_work site:\n%s", label, p.raw)
		}
		if cpuSite.SelfCPUNs+cpuSite.InclCPUNs <= 0 {
			t.Fatalf("%s expected cpu_work CPU time > 0, got %+v", label, cpuSite)
		}
		if waitSite.WaitNs <= waitSite.SelfCPUNs || waitSite.WaitNs < 20_000_000 {
			t.Fatalf("%s expected wait_work wait_ns > self_cpu_ns and >=20ms, got %+v", label, waitSite)
		}
		if cpuSite.InclCPUNs <= waitSite.SelfCPUNs {
			t.Fatalf("%s expected cpu_work incl_cpu_ns (%d) > wait_work self_cpu_ns (%d)", label, cpuSite.InclCPUNs, waitSite.SelfCPUNs)
		}

		// (b) Attribution to original callee after leaf inlining.
		inlined, ok := findInlinedSite(p.sites, "inline_mix")
		if !ok {
			t.Fatalf("%s missing inlined inline_mix site with parent_site_id >= 0:\n%s", label, p.raw)
		}
		parent, ok := findSiteByID(p.sites, inlined.ParentSiteID)
		if !ok || parent.Func != "cpu_work" {
			t.Fatalf("%s inlined inline_mix has unexpected parent=%+v (found=%v)", label, parent, ok)
		}

		// (c) Call counts and allocation attribution.
		pureSite, ok := findSite(p.sites, "pure_arith")
		if !ok || pureSite.Calls != 3 {
			t.Fatalf("%s expected pure_arith calls=3, got %+v (found=%v)", label, pureSite, ok)
		}
		if pureSite.AllocCount != 0 || pureSite.AllocBytes != 0 {
			t.Fatalf("%s expected pure_arith alloc_count=0 alloc_bytes=0, got %+v", label, pureSite)
		}
		allocSite, ok := findSite(p.sites, "alloc_work")
		if !ok || allocSite.Calls != 2 {
			t.Fatalf("%s expected alloc_work calls=2, got %+v (found=%v)", label, allocSite, ok)
		}
		if allocSite.AllocCount <= 0 || allocSite.AllocBytes <= 0 {
			t.Fatalf("%s expected alloc_work alloc_count>0 and alloc_bytes>0, got %+v", label, allocSite)
		}
		throwSite, ok := findSite(p.sites, "throw_helper")
		if !ok || throwSite.Calls != 1 {
			t.Fatalf("%s expected throw_helper calls=1, got %+v (found=%v)", label, throwSite, ok)
		}
	}

	// (e) Site name and call count parity between JIT and AOT.
	aotCounts := make(map[string]int64, len(aotProf.sites))
	for _, s := range aotProf.sites {
		aotCounts[s.Func] += s.Calls
	}
	jitCounts := make(map[string]int64, len(jitProf.sites))
	for _, s := range jitProf.sites {
		jitCounts[s.Func] += s.Calls
	}
	if len(aotCounts) != len(jitCounts) {
		t.Fatalf("JIT/AOT site set mismatch:\naot=%v\njit=%v", aotCounts, jitCounts)
	}
	for fn, aotCalls := range aotCounts {
		jitCalls, ok := jitCounts[fn]
		if !ok || jitCalls != aotCalls {
			t.Fatalf("JIT/AOT call count mismatch for %s: aot=%d jit=%d (ok=%v)", fn, aotCalls, jitCalls, ok)
		}
	}

	// Negative boundary: unwritable JOSS_PROFILE_OUT emits [JOSS-PROF-001] without crashing or altering stdout.
	badOut := filepath.Join(dir, "missing-dir", "out.jsonl")
	badStdout, badStderr, badCode := runCLIWithStreams(t, dir, []string{"JOSS_PROFILE=1", "JOSS_PROFILE_OUT=" + badOut}, exeOn)
	if badCode != 0 || badStdout != offStdout || !strings.Contains(badStderr, "[JOSS-PROF-001]") {
		t.Fatalf("expected [JOSS-PROF-001] and intact stdout on bad output path: code=%d stdout=%q stderr=%q", badCode, badStdout, badStderr)
	}
}

func TestNativeProfiler_HTTPSummaryAndSecretSanitization(t *testing.T) {
	dir := t.TempDir()
	// Reserve an ephemeral loopback port, close it so Joss can bind it immediately.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dbPath := filepath.ToSlash(filepath.Join(dir, "prof.sqlite"))
	routesSrc := `
Router::post("/api/login", func() {
    array $rows = __joss_db_query("SELECT name FROM users WHERE id = ?", [1])
    array<string> $alloc = ["ok", "row", strval(count($rows))]
    return response(json_encode({"count": count($rows), "tag": $alloc[0]}), 200)
})
Router::get("/api/bare", func() {
    return response("bare-ok", 200)
})
`
	// Handle real TCP requests via Socket::listen + HttpServer::handleClient so main exits and flushes cleanly.
	src := fmt.Sprintf(`
__joss_db_execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT)", [])
__joss_db_execute("INSERT INTO users (id, name) VALUES (?, ?)", [1, "alice"])

var $server = Socket::listen("127.0.0.1", "%d")
print("READY")
var $client1 = $server->accept()
HttpServer::handleClient($client1)
var $client2 = $server->accept()
HttpServer::handleClient($client2)
$server->close()
`, port)

	if err := os.WriteFile(filepath.Join(dir, "routes.joss"), []byte(routesSrc), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	exe, log, err := wbBuildWithCLI(t, dir, "main.joss", "http_prof", "native", "--profile")
	if err != nil {
		t.Fatalf("build http_prof failed: %v\n%s", err, log)
	}

	profPath := filepath.Join(dir, "http.jsonl")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "JOSS_PROFILE=1", "JOSS_PROFILE_OUT="+profPath, "DB_DRIVER=sqlite", "DB_CONNECTION=sqlite", "DB_DATABASE="+dbPath)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	readyLine, err := bufio.NewReader(stdoutPipe).ReadString('\n')
	if err != nil || !strings.Contains(readyLine, "READY") {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("server failed to print READY: line=%q err=%v stderr=%s", readyLine, err, stderr.String())
	}

	addr := "127.0.0.1:" + strconv.Itoa(port)
	sendReq := func(rawReq string) string {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("dial %s: %v", addr, err)
		}
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			_ = conn.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("write request: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		respBytes, _ := io.ReadAll(conn)
		_ = conn.Close()
		return string(respBytes)
	}

	body := `{"password":"SUPERSECRET"}`
	req1 := fmt.Sprintf("POST /api/login?secret_token=xyz&user=alice HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer SECRET\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	if resp := sendReq(req1); !strings.Contains(resp, "200") {
		_ = cmd.Wait()
		t.Fatalf("expected HTTP 200 for /api/login, got: %q (stderr=%s)", resp, stderr.String())
	}
	req2 := "GET /api/bare?secret_token=barxyz\nAuthorization: Bearer BARESECRET\r\nHost: localhost\r\nConnection: close\r\n\r\n"
	if resp := sendReq(req2); !strings.Contains(resp, "200") && !strings.Contains(resp, "400") {
		_ = cmd.Wait()
		t.Fatalf("unexpected response for bare-LF request: %q (stderr=%s)", resp, stderr.String())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("http_prof exited with error: %v stderr=%s", err, stderr.String())
	}

	prof := parseProfileJSONL(t, profPath)
	if prof.summary.StackMismatch != 0 || prof.summary.RequestOverflow != 0 || prof.summary.RecordedRequests != 2 {
		t.Fatalf("unexpected HTTP profile summary: %+v\nraw:\n%s", *prof.summary, prof.raw)
	}
	if len(prof.requests) != 2 {
		t.Fatalf("expected 2 request entries, got %d:\n%s", len(prof.requests), prof.raw)
	}
	rec := prof.requests[0]
	if rec.Method != "POST" || rec.Route != "/api/login" {
		t.Fatalf("unexpected sanitized method/route: %+v", rec)
	}
	if prof.requests[1].Method != "GET" || prof.requests[1].Route != "/api/bare" {
		t.Fatalf("unexpected bare-LF sanitized method/route: %+v", prof.requests[1])
	}
	if rec.WallUs == nil || rec.CPUUs == nil || rec.NetReadUs == nil || rec.NetWriteUs == nil ||
		rec.TLSHandshakeUs == nil || rec.TLSRecordUs == nil || rec.SQLUs == nil ||
		rec.GCRuns == nil || rec.GCPauseNs == nil || rec.AllocBytes == nil {
		t.Fatalf("request entry missing required breakdown fields: %+v\nraw:\n%s", rec, prof.raw)
	}
	if *rec.SQLUs <= 0 || *rec.AllocBytes <= 0 {
		t.Fatalf("expected sql_us > 0 and alloc_bytes > 0 for SQLite+alloc route, got sql_us=%d alloc_bytes=%d", *rec.SQLUs, *rec.AllocBytes)
	}

	for _, forbidden := range []string{
		"secret_token", "xyz", "user=alice", "alice",
		"Authorization", "Bearer", "SECRET", "BARESECRET",
		"password", "SUPERSECRET",
	} {
		if strings.Contains(prof.raw, forbidden) {
			t.Fatalf("profiler output leaked secret/query/header/body token %q:\n%s", forbidden, prof.raw)
		}
	}
}
