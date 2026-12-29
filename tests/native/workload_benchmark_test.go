package native_test

import (
	"context"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// One independent process and database per round. Timers exclude process startup,
// setup, validation by the independent reader and the explicit collection.
func TestBenchmark_SQLiteAndTasks(t *testing.T) {
	if os.Getenv("JOSS_PERF_BASELINE") != "1" {
		t.Skip("opt in with JOSS_PERF_BASELINE=1")
	}
	const src = `
public func cycle(int $i): void {
    int $h = JossPureSQLiteRegistry::open("bench.sqlite")
    guard ($h > 0) : { throw "open" }
    int $inserted = JossPureSQLiteRegistry::executeHandle($h, "INSERT INTO items (id,val) VALUES (?,?)", [$i,$i], true,true,[])
    guard ($inserted == 1) : { throw "insert" }
    int $updated = JossPureSQLiteRegistry::executeHandle($h, "UPDATE items SET val = ? WHERE id = ?", [$i + 1000,$i], true,true,[])
    guard ($updated == 1) : { throw "update" }
    array $rows = JossPureSQLiteRegistry::queryHandle($h, "SELECT val FROM items WHERE id = ?", [$i], true)
    guard (count($rows) == 1 && intval($rows[0]["val"]) == $i + 1000) : { throw "read" }
    guard (JossPureSQLiteRegistry::close($h)) : { throw "close" }
}
public func task(int $i): void {
    var $work = async { return $i + 1 }
    guard (await($work) === $i + 1) : { throw "await" }
}
int $init = JossPureSQLiteRegistry::open("bench.sqlite")
guard ($init > 0) : { throw "open" }
JossPureSQLiteRegistry::executeHandle($init,"CREATE TABLE items (id INTEGER PRIMARY KEY, val INTEGER)",[],true,true,[])
guard (JossPureSQLiteRegistry::close($init)) : { throw "close" }
int $i = 1
while ($i <= 5) {
    cycle($i)
    task($i)
    $i++
}
JossSQLiteRollbackJournal::resetWriteStats()
int $rss = Memory::rss()
int $before = Memory::gcStats()["total_pause_ns"]
float $start = microtime(true)
while ($i <= 45) {
    cycle($i)
    $i++
}
float $mid = microtime(true)
$i = 0
// A shorter batch can fit in one Windows wall-clock tick.
while ($i < 2000) {
    task($i)
    $i++
}
float $end = microtime(true)
int $after = Memory::rss()
int $paused = Memory::gcStats()["total_pause_ns"] - $before
map $io = JossSQLiteRollbackJournal::writeStats()
Memory::gcCollect()
guard (Memory::gcStats()["thread_handles"] == 0 && __joss_memory_check_integrity()) : { throw "cleanup" }
print(strval($mid - $start))
print(strval($end - $mid))
print($rss)
print($after)
print($paused)
print(Memory::rss())
print(intval($io["bytes_written"]))
print(intval($io["journal_bytes_written"]))
print(intval($io["pages_modified"]))
print(intval($io["sync_calls"]))
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	exe, log, err := wbBuildWithCLI(t, dir, "main.joss", "workload", "auto")
	if err != nil {
		t.Fatalf("%v %s", err, log)
	}
	assertNoSQLiteOrTLSImportsELF(t, exe)
	for round := -2; round <= 10; round++ {
		d := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		cmd := exec.CommandContext(ctx, exe)
		cmd.Dir = d
		out, err := cmd.CombinedOutput()
		cancel()
		fields := strings.Fields(string(out))
		if err != nil || len(fields) != 10 {
			t.Fatalf("%v: %s", err, out)
		}
		for i, v := range fields {
			val, err := strconv.ParseFloat(v, 64)
			if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 || (val == 0 && i != 4) {
				t.Fatalf("metric %d invalid: %s", i, v)
			}
		}
		dbPath := filepath.Join(d, "bench.sqlite")
		file, err := os.Stat(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		db := openModerncSQLite(t, dbPath)
		assertModerncIntegrityAndFK(t, db)
		var count int
		err = db.QueryRow("SELECT COUNT(*) FROM items WHERE id BETWEEN 1 AND 45 AND val=id+1000").Scan(&count)
		if closeErr := db.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil || count != 45 {
			t.Fatalf("reopen: %v rows=%d", err, count)
		}
		t.Logf("workload round=%d db_bytes=%d bytes_written=%s journal_bytes_written=%s pages_modified=%s sync_calls=%s sqlite40_s=%s task2000_s=%s rss_before=%s rss_after=%s pause_ns=%s rss_gc=%s",
			round, file.Size(), fields[6], fields[7], fields[8], fields[9], fields[0], fields[1], fields[2], fields[3], fields[4], fields[5])
	}
}
