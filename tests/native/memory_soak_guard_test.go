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
Memory::trim()
int $rssBefore = Memory::rss()

int $i = 5
while ($i < 45) {
    runIteration($i)
    $i = $i + 1
}
Memory::trim()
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
Memory::trim()
int $rssBefore = Memory::rss()

// 4,000 iterations stayed below 8 MiB even with permanent header copies.
int $work = parseHeadersLoop(12000)
guard ($work > 0) : { throw "work failed" }
Memory::trim()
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
