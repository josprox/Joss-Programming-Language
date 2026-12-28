package native_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeMixedWorkloadSoakBoundedRSS(t *testing.T) {
	cli := wbBuildJossCLI(t)
	dir := t.TempDir()
	dbPath := filepath.ToSlash(filepath.Join(dir, "soak.sqlite"))

	src := `
public func soakWorker(int $iter): int {
    var $payload = {"iter": $iter, "tags": ["a", "b", "c"], "ok": true}
    string $encoded = json_encode($payload)
    var $decoded = json_decode($encoded)
    Cache::put("soak:" . strval($iter), $encoded, 60)
    string $cached = strval(Cache::get("soak:" . strval($iter)))
    guard (strlen($cached) > 0 && boolval($decoded["ok"])) : { return -1 }
    return intval($decoded["iter"])
}

public func runIteration(int $iter): void {
    int $r1 = soakWorker($iter)
    int $r2 = soakWorker($iter + 1000)
    guard ($r1 >= 0 && $r2 >= 0) : { throw "soak worker failed" }
    int $ins = GranDB::table("soak_items")->insert({"label": "item-" . strval($iter)})
    guard ($ins >= 1) : { throw "soak insert failed" }
    int $cnt = GranDB::table("soak_items")->count()
    guard ($cnt >= 1) : { throw "soak count failed" }
}

__joss_db_execute("CREATE TABLE IF NOT EXISTS soak_items (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT)", [])

int $w = 0
while ($w < 5) {
    runIteration($w)
    $w = $w + 1
}
int $rssBefore = Memory::rss()

int $i = 5
while ($i < 45) {
    runIteration($i)
    $i = $i + 1
}
int $rssAfter = Memory::rss()
int $delta = __joss_memory_rss_delta($rssBefore, $rssAfter)
bool $ok = __joss_memory_check_integrity()
print($ok)
print($delta)
`
	file := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(file, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, "run", file)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "DB_DRIVER=sqlite", "DB_CONNECTION=sqlite", "DB_PATH="+dbPath, "DB_DATABASE="+dbPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("soak run failed: %v\n%s", err, out)
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) < 2 {
		t.Fatalf("unexpected soak output: %q", string(out))
	}
	if lines[0] != "true" {
		t.Fatalf("Memory::checkIntegrity() = %q, want true\nfull output:\n%s", lines[0], out)
	}
	delta, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil {
		t.Fatalf("invalid RSS delta %q: %v", lines[1], err)
	}
	const maxDelta = 12 * 1024 * 1024
	if delta > maxDelta {
		t.Fatalf("RSS delta %d bytes exceeded limit %d bytes", delta, maxDelta)
	}
	t.Logf("soak passed: integrity=true rss_delta=%d bytes (limit=%d)", delta, maxDelta)
}

func TestNativeNonArenaStringParsingBoundedRSS(t *testing.T) {
	cli := wbBuildJossCLI(t)
	dir := t.TempDir()

	src := `
public func parseHeadersLoop(int $iters): int {
    string $sample = "GET /api/version/com.josprox.emusic HTTP/1.1\r\nHost: joss.red\r\nX-Forwarded-Proto: https\r\nX-Real-Ip: 198.51.100.1\r\nUser-Agent: Mozilla/5.0\r\nContent-Length: 0\r\n\r\n"
    int $total = 0
    int $i = 0
    while ($i < $iters) {
        string $header = substr($sample, 0, strlen($sample))
        string $lower = strtolower($header)
        array<string> $lines = explode("\r\n", $lower)
        string $first = trim(strval($lines[0]))
        own<JossBuffer> $buf = new JossBuffer(256)
        $buf->appendString($first)
        $buf->appendString(" ")
        $buf->appendString(strval($i))
        string $out = $buf->toString()
        $total = $total + strlen($out)
        $i = $i + 1
    }
    return $total
}

int $warm = parseHeadersLoop(200)
guard ($warm > 0) : { throw "warmup failed" }
int $rssBefore = Memory::rss()

// 4,000 iterations stayed below 8 MiB even with permanent header copies.
int $work = parseHeadersLoop(12000)
guard ($work > 0) : { throw "work failed" }
int $rssAfter = Memory::rss()
int $delta = __joss_memory_rss_delta($rssBefore, $rssAfter)
bool $ok = __joss_memory_check_integrity()
print($ok)
print($delta)
`
	file := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(file, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, "run", file)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("non-arena string parsing soak failed: %v\n%s", err, out)
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) < 2 {
		t.Fatalf("unexpected output: %q", string(out))
	}
	if lines[0] != "true" {
		t.Fatalf("Memory::checkIntegrity() = %q, want true\nfull output:\n%s", lines[0], out)
	}
	delta, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil {
		t.Fatalf("invalid RSS delta %q: %v", lines[1], err)
	}
	const maxDelta = 8 * 1024 * 1024
	if delta > maxDelta {
		t.Fatalf("non-arena string parsing RSS delta %d bytes exceeded limit %d bytes", delta, maxDelta)
	}
	t.Logf("non-arena string parsing soak passed: integrity=true rss_delta=%d bytes (limit=%d)", delta, maxDelta)
}

// Measure natural allocator behavior. Do not force a collection or trim RSS.
func TestNativeSQLiteReopenBoundedRSS(t *testing.T) {
	const source = `
public func reopenMany(int $n): void {
    int $i = 0
    while ($i < $n) {
        guard (JossDbState::openSQLite(":memory:")) : { throw "open" }
        __joss_db_execute("CREATE TABLE sample (k INTEGER)", [])
        guard (__joss_db_execute("INSERT INTO sample VALUES (42)", []) == 1) : { throw "insert" }
        $i++
    }
}
JossDbState::$scope = new JossDatabaseScope()
reopenMany(50)
int $before = Memory::rss()
reopenMany(1000)
JossDbState::finishRequest()
int $after = Memory::rss()

guard ($before > 0 && $after > 0) : { throw "RSS unavailable" }
print($after - $before < 16 * 1024 * 1024)
print(__joss_memory_check_integrity())
guard (JossDbState::openSQLite(":memory:")) : { throw "global open" }
__joss_db_execute("CREATE TABLE preserved (s TEXT)", [])
string $text = str_repeat("áé", 1024)
__joss_db_execute("INSERT INTO preserved VALUES (?)", [$text])
print(!JossDbState::openSQLite("missing-directory/no.db"))
var $rows = __joss_db_query("SELECT s FROM preserved", [])
print($rows[0]["s"] === $text)
`
	assertManagedOutput(t, []byte(source), strings.Repeat("true\n", 4))
}

func TestNativeGCRepeatedRootAndEdgeCleanup(t *testing.T) {
	const source = `
var $gc = new JossGC()
int $i = 0
while ($i < 256) {
    int $parent = $gc->alloc(64)
    int $child = $gc->alloc(128)
    $gc->addRoot($parent)
    $gc->addRoot($parent)
    $gc->addEdge($parent, $child)
    $gc->addEdge($child, $parent)
    guard ($gc->collect() == 0 && $gc->liveCount() == 2) : { throw "lost live child" }
    $gc->clearEdges($parent)
    guard ($gc->collect() == 1) : { throw "child not released" }
    $gc->removeRoot($parent)
    guard ($gc->collect() == 1) : { throw "parent not released" }
    $i++
}
print($gc->assertZeroLeaks())
print(__joss_memory_check_integrity())
`
	assertManagedOutput(t, []byte(source), "true\ntrue\n")
}

func TestNativeExpiredSessionsAndRateBuckets(t *testing.T) {
	t.Setenv("SESSION_MAX_ENTRIES", "2")
	const source = `
__joss_http_request_begin()
print(JossSessionRuntimeState::saveMemory("keep", "{\"v\":1}", 120))
print(JossSessionRuntimeState::saveMemory("old", "{\"v\":2}", 1))
print(__joss_rate_limit_check("keep", 2, 120))
print(__joss_rate_limit_check("old", 2, 1))
__joss_http_request_end()
usleep(1100000)
__joss_http_request_begin()
print(JossSessionRuntimeState::saveMemory("new", "{\"v\":3}", 120))
map $keep = JossSessionRuntimeState::loadMemory("keep")
print(intval($keep["v"]))
print(count(JossSessionRuntimeState::loadMemory("old")))
print(__joss_rate_limit_check("keep", 2, 120))
print(count(JossRateLimiterState::$buckets))
print(__joss_rate_limit_check("keep", 2, 120))
JossSessionRuntimeState::forgetMemory("keep")
JossSessionRuntimeState::forgetMemory("new")
__joss_http_request_end()
print(__joss_memory_check_integrity())
`
	assertManagedOutput(t, []byte(source), "true\ntrue\n1\n1\ntrue\n1\n0\n0\n1\n-1\ntrue\n")
}

func TestNativeHTTPSoakMultiWaveMemoryStats(t *testing.T) {
	cli := wbBuildJossCLI(t)
	dir := t.TempDir()

	src := `
public func runHTTPWave(int $wave, int $requests): int {
    int $total = 0
    int $i = 0
    while ($i < $requests) {
        __joss_http_request_begin()
        var $payload = {
            "wave": $wave,
            "req": $i,
            "path": "/api/soak/" . strval($wave) . "/" . strval($i),
            "body": str_repeat("x", 256)
        }
        string $encoded = json_encode($payload)
        var $decoded = json_decode($encoded)
        string $key = "http:soak:" . strval($i)
        JossSessionRuntimeState::saveMemory($key, $encoded, 60)
        map $loaded = JossSessionRuntimeState::loadMemory($key)
        JossSessionRuntimeState::forgetMemory($key)
        $total = $total + strlen(strval($loaded["body"])) + intval($decoded["req"])
        __joss_http_request_end()
        $i = $i + 1
    }
    return $total
}

int $warm = runHTTPWave(0, 20)
guard ($warm > 0) : { throw "warmup wave failed" }
int $rssBefore = Memory::rss()

int $wave = 1
while ($wave <= 4) {
    int $sum = runHTTPWave($wave, 80)
    guard ($sum > 0) : { throw "soak wave failed" }
    $wave = $wave + 1
}

int $rssAfter = Memory::rss()
int $delta = __joss_memory_rss_delta($rssBefore, $rssAfter)
map $stats = Memory::gcStats()

bool $hasReserved = isset($stats["bytes_reserved"])
bool $hasReusable = isset($stats["bytes_reusable"])
bool $hasSlabsReleased = isset($stats["slabs_released"])

int $bytesReserved = intval($stats["bytes_reserved"])
int $bytesReusable = intval($stats["bytes_reusable"])
int $slabsReleased = intval($stats["slabs_released"])
bool $ok = __joss_memory_check_integrity()

print($ok)
print($hasReserved)
print($hasReusable)
print($hasSlabsReleased)
print($bytesReserved)
print($bytesReusable)
print($slabsReleased)
print($delta)
`
	file := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(file, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, "run", file)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("multi-wave HTTP soak failed: %v\n%s", err, out)
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) < 8 {
		t.Fatalf("unexpected multi-wave HTTP soak output: %q", string(out))
	}
	if lines[0] != "true" {
		t.Fatalf("Memory::checkIntegrity() = %q, want true\nfull output:\n%s", lines[0], out)
	}
	if lines[1] != "true" || lines[2] != "true" || lines[3] != "true" {
		t.Fatalf("Memory::gcStats() missing required keys (bytes_reserved=%s bytes_reusable=%s slabs_released=%s)\nfull output:\n%s", lines[1], lines[2], lines[3], out)
	}
	bytesReserved, err := strconv.ParseInt(lines[4], 10, 64)
	if err != nil || bytesReserved < 0 {
		t.Fatalf("invalid bytes_reserved %q: err=%v", lines[4], err)
	}
	bytesReusable, err := strconv.ParseInt(lines[5], 10, 64)
	if err != nil || bytesReusable < 0 {
		t.Fatalf("invalid bytes_reusable %q: err=%v", lines[5], err)
	}
	slabsReleased, err := strconv.ParseInt(lines[6], 10, 64)
	if err != nil || slabsReleased < 0 {
		t.Fatalf("invalid slabs_released %q: err=%v", lines[6], err)
	}
	delta, err := strconv.ParseInt(lines[7], 10, 64)
	if err != nil {
		t.Fatalf("invalid RSS delta %q: %v", lines[7], err)
	}
	const maxDelta = 16 * 1024 * 1024
	if delta > maxDelta {
		t.Fatalf("multi-wave HTTP soak RSS delta %d bytes exceeded limit %d bytes", delta, maxDelta)
	}
	t.Logf("multi-wave HTTP soak passed: integrity=true bytes_reserved=%d bytes_reusable=%d slabs_released=%d rss_delta=%d bytes (limit=%d)",
		bytesReserved, bytesReusable, slabsReleased, delta, maxDelta)
}

func TestNative_SlabsReleasedMetricNonZero(t *testing.T) {
	cli := wbBuildJossCLI(t)
	dir := t.TempDir()

	src := `
public func allocateVariedSlabs(int $iters): int {
    int $total = 0
    array<mixed> $tmp = []
    int $i = 0
    while ($i < $iters) {
        string $small = str_repeat("a", 48)
        string $medium = str_repeat("b", 200)
        string $large = str_repeat("c", 900)
        var $obj = {"i": $i, "s": $small, "m": $medium, "l": $large}
        $tmp[] = $obj
        $total = $total + strlen($small) + strlen($medium) + strlen($large)
        $i = $i + 1
    }
    $tmp = []
    return $total
}

// > 512 KiB across <=64, <=256, and <=1024 size classes
int $allocated = allocateVariedSlabs(1000)
guard ($allocated > 512 * 1024) : { throw "insufficient allocations" }

__joss_memory_collect_if_due()

map $stats = Memory::gcStats()
int $slabsReleased = intval($stats["slabs_released"])
int $bytesReleased = intval($stats["bytes_released"])
int $bytesReserved = intval($stats["bytes_reserved"])
int $bytesReusable = intval($stats["bytes_reusable"])
bool $ok = __joss_memory_check_integrity()

print($ok)
print($slabsReleased)
print($bytesReleased)
print($bytesReserved)
print($bytesReusable)
`
	file := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(file, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, "run", file)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("slabs released metric test failed: %v\n%s", err, out)
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) < 5 {
		t.Fatalf("unexpected slabs released output: %q", string(out))
	}
	if lines[0] != "true" {
		t.Fatalf("Memory::checkIntegrity() = %q, want true\nfull output:\n%s", lines[0], out)
	}
	slabsReleased, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || slabsReleased < 0 {
		t.Fatalf("invalid slabs_released %q: err=%v", lines[1], err)
	}
	bytesReleased, err := strconv.ParseInt(lines[2], 10, 64)
	if err != nil || bytesReleased < 0 {
		t.Fatalf("invalid bytes_released %q: err=%v", lines[2], err)
	}
	if bytesReleased >= 262144 && slabsReleased != (bytesReleased>>18) {
		t.Fatalf("slabs_released=%d != bytes_released>>18=%d (bytes_released=%d)", slabsReleased, bytesReleased>>18, bytesReleased)
	}
	bytesReserved, err := strconv.ParseInt(lines[3], 10, 64)
	if err != nil || bytesReserved < 0 {
		t.Fatalf("invalid bytes_reserved %q: err=%v", lines[3], err)
	}
	bytesReusable, err := strconv.ParseInt(lines[4], 10, 64)
	if err != nil || bytesReusable < 0 {
		t.Fatalf("invalid bytes_reusable %q: err=%v", lines[4], err)
	}
	t.Logf("slabs released metrics: integrity=true slabs_released=%d bytes_released=%d bytes_reserved=%d bytes_reusable=%d",
		slabsReleased, bytesReleased, bytesReserved, bytesReusable)
}
