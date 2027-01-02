package native_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeSQLiteDirtyPageWriteAmplification(t *testing.T) {
	const src = `
public func makePad(string $ch, int $count): string {
    string $out = ""
    int $i = 0
    while ($i < $count) {
        $out = $out . $ch
        $i++
    }
    return $out
}

public func formatId(int $id): string {
    string $s = strval($id)
    while (strlen($s) < 6) {
        $s = "0" . $s
    }
    return $s
}

string $dbPath = "dirty_amp.sqlite"
string $padA = makePad("A", 700)
string $padB = makePad("B", 700)

// 1. Build a real multi-page SQLite DB (>= 32 pages / >= 128 KiB) on disk.
int $h = JossPureSQLiteRegistry::open($dbPath)
guard ($h > 0) : { throw "open init failed" }
JossPureSQLiteRegistry::executeHandle($h, "CREATE TABLE records (id INTEGER PRIMARY KEY, tag TEXT, payload TEXT)", [], true, true, [])
JossPureSQLiteRegistry::executeHandle($h, "BEGIN", [], true, true, [])
int $i = 1
while ($i <= 250) {
    string $tag = "TAG_" . formatId($i)
    string $payload = "ROW_" . formatId($i) . "_" . $padA
    int $ins = JossPureSQLiteRegistry::executeHandle($h, "INSERT INTO records (id, tag, payload) VALUES (?, ?, ?)", [$i, $tag, $payload], true, true, [])
    guard ($ins == 1) : { throw "insert failed" }
    $i++
}
JossPureSQLiteRegistry::executeHandle($h, "COMMIT", [], true, true, [])
guard (JossPureSQLiteRegistry::close($h)) : { throw "close init failed" }

JossBytes $initialBytes = JossOS::readFileBytes($dbPath, 67108864)
map $initialHeader = JossSQLiteFormat::parseHeader($initialBytes)
int $pageSize = intval($initialHeader["pageSize"])
int $dbBytesBefore = $initialBytes->len()
int $pagesTotal = intval($dbBytesBefore / $pageSize)
guard ($pageSize >= 4096 && $pagesTotal >= 32 && $dbBytesBefore >= 131072) : {
    throw "database did not reach >= 32 pages / >= 128 KiB"
}

// 2. Reopen, reset write stats, and update 1 single row with identical byte width.
int $hUpd = JossPureSQLiteRegistry::open($dbPath)
guard ($hUpd > 0) : { throw "open update failed" }

JossSQLiteRollbackJournal::resetWriteStats()
map $snapBefore = JossSQLiteRollbackJournal::writeStats()
guard (intval($snapBefore["bytes_written"]) == 0 && intval($snapBefore["journal_bytes_written"]) == 0 && intval($snapBefore["pages_modified"]) == 0 && intval($snapBefore["sync_calls"]) == 0) : {
    throw "resetWriteStats did not zero counters"
}

int $targetId = 125
string $newTag = "UPD_" . formatId($targetId)
string $newPayload = "NEW_" . formatId($targetId) . "_" . $padB
int $updated = JossPureSQLiteRegistry::executeHandle($hUpd, "UPDATE records SET tag = ?, payload = ? WHERE id = ?", [$newTag, $newPayload, $targetId], true, true, [])
guard ($updated == 1) : { throw "single-row update failed" }

map $stats = JossSQLiteRollbackJournal::writeStats()
int $bytesWritten = intval($stats["bytes_written"])
int $journalBytesWritten = intval($stats["journal_bytes_written"])
int $pagesModified = intval($stats["pages_modified"])
int $syncCalls = intval($stats["sync_calls"])
guard (JossPureSQLiteRegistry::close($hUpd)) : { throw "close update failed" }

JossBytes $afterBytes = JossOS::readFileBytes($dbPath, 67108864)
int $dbBytesAfter = $afterBytes->len()
guard ($dbBytesAfter == $dbBytesBefore) : {
    throw "same-size update unexpectedly changed file length"
}

// 3. Verify persistence across reopen and SQL ROLLBACK integrity.
int $hCheck = JossPureSQLiteRegistry::open($dbPath)
guard ($hCheck > 0) : { throw "reopen failed" }
array $rows = JossPureSQLiteRegistry::queryHandle($hCheck, "SELECT tag, payload FROM records WHERE id = ?", [$targetId], true)
guard (count($rows) == 1 && strval($rows[0]["tag"]) == $newTag && strval($rows[0]["payload"]) == $newPayload) : {
    throw "updated row did not persist across reopen"
}
array $neighbor = JossPureSQLiteRegistry::queryHandle($hCheck, "SELECT tag FROM records WHERE id = ?", [124], true)
guard (count($neighbor) == 1 && strval($neighbor[0]["tag"]) == "TAG_000124") : {
    throw "neighbor row changed unexpectedly"
}

// SQL ROLLBACK must discard uncommitted changes.
JossPureSQLiteRegistry::executeHandle($hCheck, "BEGIN", [], true, true, [])
int $rbUpd = JossPureSQLiteRegistry::executeHandle($hCheck, "UPDATE records SET tag = ? WHERE id = ?", ["ROLLED_BACK", $targetId], true, true, [])
guard ($rbUpd == 1) : { throw "tx update before rollback failed" }
JossPureSQLiteRegistry::executeHandle($hCheck, "ROLLBACK", [], true, true, [])
guard (JossPureSQLiteRegistry::close($hCheck)) : { throw "close after rollback failed" }

int $hAfterRb = JossPureSQLiteRegistry::open($dbPath)
guard ($hAfterRb > 0) : { throw "reopen after SQL rollback failed" }
array $rowsAfterRb = JossPureSQLiteRegistry::queryHandle($hAfterRb, "SELECT tag, payload FROM records WHERE id = ?", [$targetId], true)
guard (count($rowsAfterRb) == 1 && strval($rowsAfterRb[0]["tag"]) == $newTag && strval($rowsAfterRb[0]["payload"]) == $newPayload) : {
    throw "SQL ROLLBACK failed to preserve committed row"
}
guard (JossPureSQLiteRegistry::close($hAfterRb)) : { throw "close after SQL rollback verify failed" }

// 4. Verify physical rollback journal crash-recovery integrity on page 1 + page 2.
JossBytes $cleanImage = JossOS::readFileBytes($dbPath, 67108864)
JossBytes $hotJournal = JossSQLiteRollbackJournal::encodePages($cleanImage, [1, 2], 67108864)
JossOS::installFileNew($dbPath . "-journal", $hotJournal)

int $rawFd = JossOS::openLockableRaw($dbPath, true)
guard ($rawFd != 0) : { throw "openLockableRaw for simulated crash failed" }
JossBytes $corrupt = new JossBytes()
int $ci = 0
while ($ci < 256) {
    $corrupt->writeU8(170)
    $ci++
}
JossOS::writeStreamAtRaw($rawFd, $pageSize + 64, $corrupt)
guard (JossOS::syncRaw($rawFd) == 0 && JossOS::fcloseRaw($rawFd) == 0) : {
    throw "simulated crash write failed"
}

int $hRecovered = JossPureSQLiteRegistry::open($dbPath)
guard ($hRecovered > 0) : { throw "open with hot journal recovery failed" }
array $cntRows = JossPureSQLiteRegistry::queryHandle($hRecovered, "SELECT COUNT(*) AS c FROM records", [], true)
guard (count($cntRows) == 1 && intval($cntRows[0]["c"]) == 250) : {
    throw "recovered row count mismatch"
}
array $row1 = JossPureSQLiteRegistry::queryHandle($hRecovered, "SELECT tag FROM records WHERE id = 1", [], true)
guard (count($row1) == 1 && strval($row1[0]["tag"]) == "TAG_000001") : {
    throw "recovered page 2 row 1 mismatch"
}
array $row125 = JossPureSQLiteRegistry::queryHandle($hRecovered, "SELECT tag, payload FROM records WHERE id = ?", [$targetId], true)
guard (count($row125) == 1 && strval($row125[0]["tag"]) == $newTag && strval($row125[0]["payload"]) == $newPayload) : {
    throw "recovered updated row 125 mismatch"
}
guard (JossPureSQLiteRegistry::close($hRecovered)) : { throw "close recovered failed" }

print("db_bytes=" . strval($dbBytesAfter))
print("page_size=" . strval($pageSize))
print("pages_total=" . strval($pagesTotal))
print("bytes_written=" . strval($bytesWritten))
print("journal_bytes_written=" . strval($journalBytesWritten))
print("pages_modified=" . strval($pagesModified))
print("sync_calls=" . strval($syncCalls))
print("DIRTY_PAGE_AMP_OK")
`

	workDir := t.TempDir()
	srcFile := filepath.Join(workDir, "main.joss")
	if err := os.WriteFile(srcFile, []byte(src), 0600); err != nil {
		t.Fatalf("write main.joss: %v", err)
	}
	exePath, buildOut, err := wbBuildWithCLI(t, workDir, srcFile, "sqlite_dirty_page", "auto")
	if err != nil {
		t.Fatalf("build failed: %v\n%s", err, buildOut)
	}
	assertNoSQLiteOrTLSImportsELF(t, exePath)

	runDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exePath)
	cmd.Dir = runDir
	outBytes, err := cmd.CombinedOutput()
	out := strings.ReplaceAll(string(outBytes), "\r\n", "\n")
	if err != nil {
		t.Fatalf("run failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "DIRTY_PAGE_AMP_OK") {
		t.Fatalf("missing DIRTY_PAGE_AMP_OK in output:\n%s", out)
	}

	metrics := make(map[string]int64)
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		n, parseErr := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if parseErr != nil {
			t.Fatalf("invalid metric %q: %v", line, parseErr)
		}
		metrics[strings.TrimSpace(k)] = n
	}

	dbBytes := metrics["db_bytes"]
	pageSize := metrics["page_size"]
	pagesTotal := metrics["pages_total"]
	bytesWritten := metrics["bytes_written"]
	journalBytesWritten := metrics["journal_bytes_written"]
	pagesModified := metrics["pages_modified"]
	syncCalls := metrics["sync_calls"]

	if pageSize < 4096 || pagesTotal < 32 || dbBytes < 131072 {
		t.Fatalf("DB too small: db_bytes=%d page_size=%d pages_total=%d", dbBytes, pageSize, pagesTotal)
	}
	if pagesModified != 2 {
		t.Fatalf("expected exactly 2 dirty pages (page 1 header + 1 data page), got pages_modified=%d (bytes_written=%d, journal_bytes_written=%d)", pagesModified, bytesWritten, journalBytesWritten)
	}
	if bytesWritten <= 0 || journalBytesWritten <= 0 || syncCalls <= 0 {
		t.Fatalf("expected positive write stats, got bytes_written=%d journal_bytes_written=%d sync_calls=%d", bytesWritten, journalBytesWritten, syncCalls)
	}

	logicalDirtyPayload := pagesModified * pageSize
	totalPhysicalWritten := bytesWritten + journalBytesWritten
	writeAmp := float64(totalPhysicalWritten) / float64(logicalDirtyPayload)
	fullRewriteBaseline := 2 * dbBytes
	pctOfFullRewrite := (float64(totalPhysicalWritten) / float64(fullRewriteBaseline)) * 100.0

	if writeAmp >= 5.0 {
		t.Fatalf("write amplification too high: %.4f (total_written=%d, logical_dirty_payload=%d)", writeAmp, totalPhysicalWritten, logicalDirtyPayload)
	}
	if totalPhysicalWritten >= dbBytes {
		t.Fatalf("total_written (%d) should be far less than db_bytes (%d) and 2x db_bytes (%d)", totalPhysicalWritten, dbBytes, fullRewriteBaseline)
	}

	t.Logf("SQLite dirty-page write-amp (%s/%s): db_bytes=%d page_size=%d pages_total=%d pages_modified=%d logical_dirty_bytes=%d bytes_written=%d journal_bytes_written=%d total_physical_written=%d write_amp=%.4fx vs_2x_full_db=%.2f%% sync_calls=%d",
		runtime.GOOS, runtime.GOARCH, dbBytes, pageSize, pagesTotal, pagesModified, logicalDirtyPayload, bytesWritten, journalBytesWritten, totalPhysicalWritten, writeAmp, pctOfFullRewrite, syncCalls)

	// 5. Independent verification via modernc.org/sqlite after hot-journal recovery & reopen.
	dbPath := filepath.Join(runDir, "dirty_amp.sqlite")
	db := openModerncSQLite(t, dbPath)
	defer db.Close()
	assertModerncIntegrityAndFK(t, db)

	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM records").Scan(&count); err != nil {
		t.Fatalf("COUNT(*) query failed: %v", err)
	}
	if count != 250 {
		t.Fatalf("row count = %d, want 250", count)
	}

	var tag1, tag125, payload125 string
	if err := db.QueryRow("SELECT tag FROM records WHERE id = 1").Scan(&tag1); err != nil {
		t.Fatalf("row 1 query failed: %v", err)
	}
	if tag1 != "TAG_000001" {
		t.Fatalf("row 1 tag = %q, want TAG_000001", tag1)
	}
	if err := db.QueryRow("SELECT tag, payload FROM records WHERE id = 125").Scan(&tag125, &payload125); err != nil {
		t.Fatalf("row 125 query failed: %v", err)
	}
	wantPayload125 := "NEW_000125_" + strings.Repeat("B", 700)
	if tag125 != "UPD_000125" || payload125 != wantPayload125 {
		t.Fatalf("row 125 mismatch: tag=%q payload_len=%d", tag125, len(payload125))
	}
}
