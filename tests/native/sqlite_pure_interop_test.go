package native_test

import (
	"bytes"
	"context"
	"database/sql"
	"debug/elf"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func sqliteInteropZeroFFIMapsJoss() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return `
var $mapsFile = FileStream::open("/proc/self/maps", "r")
string $maps = ""
while (true) {
    string $chunk = $mapsFile->read(4096)
    (strlen($chunk) == 0) ? {
        break
    }
    $maps = $maps . $chunk
}
$mapsFile->close()
guard (strlen($maps) > 0) : {
    throw "/proc/self/maps read returned empty"
}
guard (str_contains($maps, "libsqlite3") == false && str_contains($maps, "libssl") == false && str_contains($maps, "libcrypto") == false) : {
    throw "Unexpected native library loaded in /proc/self/maps"
}
echo("maps_ok=true\n")
`
}

func assertNoSQLiteOrTLSImportsELF(t *testing.T, exePath string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Logf("skipping DT_NEEDED ELF check on %s", runtime.GOOS)
		return
	}
	image, err := elf.Open(exePath)
	if err != nil {
		t.Fatalf("elf.Open(%s): %v", exePath, err)
	}
	defer image.Close()
	libs, err := image.ImportedLibraries()
	if err != nil {
		t.Fatalf("ImportedLibraries(%s): %v", exePath, err)
	}
	for _, lib := range libs {
		lower := strings.ToLower(lib)
		for _, forbidden := range []string{"libsqlite3", "libssl", "libcrypto"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("binary %s has forbidden DT_NEEDED library %q", exePath, lib)
			}
		}
	}
}

func buildAndRunSQLiteInterop(t *testing.T, workDir, name, src string, extraEnv []string, timeout time.Duration) string {
	t.Helper()
	srcFile := filepath.Join(workDir, name+".joss")
	if err := os.WriteFile(srcFile, []byte(src), 0600); err != nil {
		t.Fatalf("write %s: %v", srcFile, err)
	}
	exePath, buildOut, err := wbBuildWithCLI(t, workDir, srcFile, name, "auto")
	if err != nil {
		t.Fatalf("build %s failed: %v\n%s", name, err, buildOut)
	}
	assertNoSQLiteOrTLSImportsELF(t, exePath)

	runCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, exePath)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), extraEnv...)
	outBytes, err := cmd.CombinedOutput()
	out := strings.ReplaceAll(string(outBytes), "\r\n", "\n")
	if err != nil {
		t.Fatalf("run %s failed (ctxErr=%v): %v\n%s", name, runCtx.Err(), err, out)
	}
	if !strings.Contains(out, "integrity=true") {
		t.Fatalf("%s missing integrity=true in stdout: %q", name, out)
	}
	if runtime.GOOS == "linux" && !strings.Contains(out, "maps_ok=true") {
		t.Fatalf("%s missing maps_ok=true in stdout: %q", name, out)
	}
	if !strings.Contains(out, "SQLITE_PURE_INTEROP_OK") {
		t.Fatalf("%s missing SQLITE_PURE_INTEROP_OK in stdout: %q", name, out)
	}
	return out
}

func openModerncSQLite(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open(%s): %v", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		db.Close()
		t.Fatalf("PRAGMA foreign_keys = ON on %s: %v", dbPath, err)
	}
	return db
}

func assertModerncIntegrityAndFK(t *testing.T, db *sql.DB) {
	t.Helper()
	var integrity string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil {
		t.Fatalf("PRAGMA integrity_check: %v", err)
	}
	if integrity != "ok" {
		t.Fatalf("PRAGMA integrity_check = %q, want %q", integrity, "ok")
	}
	rows, err := db.Query("PRAGMA foreign_key_check")
	if err != nil {
		t.Fatalf("PRAGMA foreign_key_check: %v", err)
	}
	defer rows.Close()
	if rows.Next() {
		var tbl, parent string
		var rowid, fkid int64
		_ = rows.Scan(&tbl, &rowid, &parent, &fkid)
		t.Fatalf("PRAGMA foreign_key_check violation: table=%q rowid=%d parent=%q fkid=%d", tbl, rowid, parent, fkid)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("PRAGMA foreign_key_check rows err: %v", err)
	}
}

func copyFileExact(t *testing.T, src, dst string) int64 {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, data, 0600); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
	return int64(len(data))
}

func assertFloatNear(t *testing.T, label string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 1e-6 {
		t.Fatalf("%s = %.12g, want %.12g", label, got, want)
	}
}

func TestNativeSQLitePureInterop(t *testing.T) {
	t.Run("PureJoss_ToModernc", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "from_joss.sqlite")

		src := fmt.Sprintf(`
guard (__joss_db_is_connected()) : {
    throw "Failed to connect to pure-Joss SQLite"
}
__joss_db_execute("PRAGMA foreign_keys = ON", [])
__joss_db_execute("CREATE TABLE parents (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL UNIQUE, title TEXT NOT NULL, score REAL, note TEXT, payload BLOB)", [])
__joss_db_execute("CREATE INDEX idx_parents_title ON parents(title)", [])
__joss_db_execute("CREATE TABLE children (id INTEGER PRIMARY KEY AUTOINCREMENT, parent_id INTEGER NOT NULL, label TEXT NOT NULL, FOREIGN KEY (parent_id) REFERENCES parents(id) ON DELETE CASCADE)", [])
__joss_db_execute("CREATE TABLE notes_setnull (id INTEGER PRIMARY KEY AUTOINCREMENT, parent_id INTEGER, memo TEXT, FOREIGN KEY (parent_id) REFERENCES parents(id) ON DELETE SET NULL)", [])
__joss_db_execute("CREATE TABLE composite_kv (tenant TEXT NOT NULL, k TEXT NOT NULL, val TEXT, raw BLOB, PRIMARY KEY (tenant, k))", [])

string $utfTitle = "Café 🚀 'uno' \"dos\""
int $ins1 = __joss_db_execute("INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, NULL, X'0001FF004142807F')", ["p1", $utfTitle, 3.14159])
int $ins2 = __joss_db_execute("INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, ?, X'')", ["p2", "Negativo", -123.75, "texto"])
int $ins3 = __joss_db_execute("INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, NULL, NULL)", ["p3", "Cero", 0.0])
int $ins4 = __joss_db_execute("INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, ?, X'DEADBEEF')", ["p4", "Borrar", 1.5, "temp"])
guard ($ins1 == 1 && $ins2 == 1 && $ins3 == 1 && $ins4 == 1) : {
    throw "Expected 1 row inserted for each parent"
}

__joss_db_execute("INSERT INTO children (parent_id, label) VALUES (?, ?)", [1, "keep-child"])
__joss_db_execute("INSERT INTO children (parent_id, label) VALUES (?, ?)", [4, "cascade-child"])
__joss_db_execute("INSERT INTO notes_setnull (parent_id, memo) VALUES (?, ?)", [4, "detached-note"])

__joss_db_execute("INSERT INTO composite_kv (tenant, k, val, raw) VALUES (?, ?, ?, X'0000')", ["t1", "k1", "v1"])
__joss_db_execute("INSERT INTO composite_kv (tenant, k, val, raw) VALUES (?, ?, ?, X'010203')", ["t1", "k2", "v2"])
__joss_db_execute("INSERT INTO composite_kv (tenant, k, val, raw) VALUES (?, ?, ?, NULL)", ["t2", "k1", "v3"])

int $h = JossDbState::dbHandle()
bool $uniqueFailed = false
try {
    JossPureSQLiteRegistry::executeHandle($h, "INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, NULL, NULL)", ["p1", "Dup", 0.0], true, true, [])
} catch ($e) {
    string $msg = strval($e)
    guard (str_contains($msg, "UNIQUE") || str_contains($msg, "PRIMARY KEY")) : {
        throw "Unexpected UNIQUE error message: " . $msg
    }
    $uniqueFailed = true
}
guard ($uniqueFailed) : {
    throw "Expected UNIQUE constraint violation on parents.code"
}

bool $pkFailed = false
try {
    JossPureSQLiteRegistry::executeHandle($h, "INSERT INTO composite_kv (tenant, k, val, raw) VALUES (?, ?, ?, NULL)", ["t1", "k1", "dup"], true, true, [])
} catch ($e) {
    string $msg = strval($e)
    guard (str_contains($msg, "UNIQUE") || str_contains($msg, "PRIMARY KEY")) : {
        throw "Unexpected composite PK error message: " . $msg
    }
    $pkFailed = true
}
guard ($pkFailed) : {
    throw "Expected composite PRIMARY KEY violation on composite_kv"
}

int $deleted = __joss_db_execute("DELETE FROM parents WHERE code = ?", ["p4"])
guard ($deleted == 1) : {
    throw "Expected deleting p4 to affect 1 row"
}

array $childrenLeft = __joss_db_query("SELECT id, parent_id, label FROM children ORDER BY id", [])
guard (count($childrenLeft) == 1 && intval($childrenLeft[0]["parent_id"]) == 1 && strval($childrenLeft[0]["label"]) == "keep-child") : {
    throw "ON DELETE CASCADE did not remove child for p4"
}

array $notesLeft = __joss_db_query("SELECT id, parent_id, memo FROM notes_setnull ORDER BY id", [])
guard (count($notesLeft) == 1 && $notesLeft[0]["parent_id"] === null && strval($notesLeft[0]["memo"]) == "detached-note") : {
    throw "ON DELETE SET NULL did not clear parent_id"
}

int $ins5 = __joss_db_execute("INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, ?, X'00FF')", ["p5", "Despues", 2.5, "after-delete"])
guard ($ins5 == 1) : {
    throw "Expected inserting p5 to affect 1 row"
}

array $p5Rows = __joss_db_query("SELECT id FROM parents WHERE code = ?", ["p5"])
guard (count($p5Rows) == 1 && intval($p5Rows[0]["id"]) == 5) : {
    throw "AUTOINCREMENT did not advance past deleted id 4"
}

array $seqRows = __joss_db_query("SELECT name, seq FROM sqlite_sequence WHERE name = ?", ["parents"])
guard (count($seqRows) == 1 && intval($seqRows[0]["seq"]) == 5) : {
    throw "sqlite_sequence for parents did not equal 5"
}

array $ic = __joss_db_query("PRAGMA integrity_check", [])
guard (count($ic) == 1 && strval($ic[0]["integrity_check"]) == "ok") : {
    throw "PRAGMA integrity_check failed in pure-Joss"
}
array $fkc = __joss_db_query("PRAGMA foreign_key_check", [])
guard (count($fkc) == 0) : {
    throw "PRAGMA foreign_key_check found violations in pure-Joss"
}

array $rows = __joss_db_query("SELECT id, code, title, score, note, typeof(payload) AS ptype, hex(payload) AS phex, length(payload) AS plen FROM parents ORDER BY id", [])
guard (count($rows) == 4) : {
    throw "Expected 4 parent rows"
}
guard (strval($rows[0]["title"]) == $utfTitle && $rows[0]["note"] === null) : {
    throw "Row 1 UTF-8 or NULL mismatch"
}
guard (strval($rows[0]["ptype"]) == "blob" && strval($rows[0]["phex"]) == "0001FF004142807F" && intval($rows[0]["plen"]) == 8) : {
    throw "Row 1 BLOB mismatch"
}
float $s0 = floatval($rows[0]["score"])
guard ($s0 > 3.14158 && $s0 < 3.14160) : {
    throw "Row 1 REAL mismatch"
}
guard (strval($rows[1]["ptype"]) == "blob" && strval($rows[1]["phex"]) == "" && intval($rows[1]["plen"]) == 0) : {
    throw "Row 2 empty BLOB mismatch"
}
float $s1 = floatval($rows[1]["score"])
guard ($s1 > -123.76 && $s1 < -123.74) : {
    throw "Row 2 negative REAL mismatch"
}
guard (strval($rows[2]["ptype"]) == "null" && $rows[2]["plen"] === null) : {
    throw "Row 3 NULL BLOB mismatch"
}
float $s2 = floatval($rows[2]["score"])
guard ($s2 > -0.000001 && $s2 < 0.000001) : {
    throw "Row 3 zero REAL mismatch"
}

guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("integrity=true\n")
%s
echo("SQLITE_PURE_INTEROP_OK\n")
`, sqliteInteropZeroFFIMapsJoss())

		buildAndRunSQLiteInterop(t, dir, "sqlite_pure_write", src, []string{"DB=sqlite", "DB_PATH=" + dbPath}, 60*time.Second)

		db := openModerncSQLite(t, dbPath)
		defer db.Close()
		assertModerncIntegrityAndFK(t, db)

		var idxCount int
		if err := db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_parents_title' AND tbl_name = 'parents'").Scan(&idxCount); err != nil {
			t.Fatalf("query index in sqlite_master: %v", err)
		}
		if idxCount != 1 {
			t.Fatalf("expected idx_parents_title in sqlite_master, got %d", idxCount)
		}

		var seq int64
		if err := db.QueryRow("SELECT seq FROM sqlite_sequence WHERE name = 'parents'").Scan(&seq); err != nil {
			t.Fatalf("query sqlite_sequence(parents): %v", err)
		}
		if seq != 5 {
			t.Fatalf("sqlite_sequence(parents) = %d, want 5", seq)
		}

		type parentRow struct {
			id          int64
			code        string
			title       string
			score       float64
			note        sql.NullString
			payload     []byte
			payloadRaw  any
			payloadType string
			payloadLen  sql.NullInt64
		}
		qRows, err := db.Query("SELECT id, code, title, score, note, payload, payload, typeof(payload), length(payload) FROM parents ORDER BY id")
		if err != nil {
			t.Fatalf("select parents: %v", err)
		}
		defer qRows.Close()
		var got []parentRow
		for qRows.Next() {
			var r parentRow
			if err := qRows.Scan(&r.id, &r.code, &r.title, &r.score, &r.note, &r.payload, &r.payloadRaw, &r.payloadType, &r.payloadLen); err != nil {
				t.Fatalf("scan parent: %v", err)
			}
			got = append(got, r)
		}
		if err := qRows.Err(); err != nil {
			t.Fatalf("parents rows err: %v", err)
		}
		if len(got) != 4 {
			t.Fatalf("got %d parents, want 4", len(got))
		}

		wantTitle := "Café 🚀 'uno' \"dos\""
		wantBlob := []byte{0x00, 0x01, 0xff, 0x00, 0x41, 0x42, 0x80, 0x7f}
		if got[0].id != 1 || got[0].code != "p1" || got[0].title != wantTitle || got[0].note.Valid || got[0].payloadType != "blob" || !bytes.Equal(got[0].payload, wantBlob) {
			t.Fatalf("row 0 mismatch: %+v", got[0])
		}
		assertFloatNear(t, "row 0 score", got[0].score, 3.14159)

		// modernc.org/sqlite@v1.60.1 columnBlob returns []byte(nil) for 0-byte BLOBs,
		// so verify empty X'' via typeof(payload)='blob', length=0, and interface dynamic type []byte.
		rawEmptyBlob, emptyIsBytes := got[1].payloadRaw.([]byte)
		if got[1].id != 2 || got[1].code != "p2" || got[1].title != "Negativo" || !got[1].note.Valid || got[1].note.String != "texto" || got[1].payloadType != "blob" || !got[1].payloadLen.Valid || got[1].payloadLen.Int64 != 0 || !emptyIsBytes || len(rawEmptyBlob) != 0 {
			t.Fatalf("row 1 mismatch: %+v (emptyIsBytes=%v rawType=%T)", got[1], emptyIsBytes, got[1].payloadRaw)
		}
		assertFloatNear(t, "row 1 score", got[1].score, -123.75)

		if got[2].id != 3 || got[2].code != "p3" || got[2].title != "Cero" || got[2].note.Valid || got[2].payloadType != "null" || got[2].payloadLen.Valid || got[2].payloadRaw != nil || got[2].payload != nil {
			t.Fatalf("row 2 mismatch: %+v", got[2])
		}
		assertFloatNear(t, "row 2 score", got[2].score, 0.0)

		if got[3].id != 5 || got[3].code != "p5" || got[3].title != "Despues" || !got[3].note.Valid || got[3].note.String != "after-delete" || got[3].payloadType != "blob" || !bytes.Equal(got[3].payload, []byte{0x00, 0xff}) {
			t.Fatalf("row 3 mismatch: %+v", got[3])
		}
		assertFloatNear(t, "row 3 score", got[3].score, 2.5)

		var childCount int
		if err := db.QueryRow("SELECT COUNT(*) FROM children").Scan(&childCount); err != nil {
			t.Fatalf("count children: %v", err)
		}
		if childCount != 1 {
			t.Fatalf("children count = %d, want 1 (ON DELETE CASCADE)", childCount)
		}

		var detachedParent sql.NullInt64
		var detachedMemo string
		if err := db.QueryRow("SELECT parent_id, memo FROM notes_setnull WHERE id = 1").Scan(&detachedParent, &detachedMemo); err != nil {
			t.Fatalf("select notes_setnull: %v", err)
		}
		if detachedParent.Valid || detachedMemo != "detached-note" {
			t.Fatalf("notes_setnull mismatch: parent=%+v memo=%q", detachedParent, detachedMemo)
		}

		var kvVal string
		var kvRaw []byte
		if err := db.QueryRow("SELECT val, raw FROM composite_kv WHERE tenant = 't1' AND k = 'k1'").Scan(&kvVal, &kvRaw); err != nil {
			t.Fatalf("select composite_kv: %v", err)
		}
		if kvVal != "v1" || !bytes.Equal(kvRaw, []byte{0x00, 0x00}) {
			t.Fatalf("composite_kv(t1,k1) mismatch: val=%q raw=%x", kvVal, kvRaw)
		}
		var kvNull []byte
		if err := db.QueryRow("SELECT raw FROM composite_kv WHERE tenant = 't2' AND k = 'k1'").Scan(&kvNull); err != nil {
			t.Fatalf("select composite_kv(t2,k1): %v", err)
		}
		if kvNull != nil {
			t.Fatalf("composite_kv(t2,k1) raw = %x, want NULL", kvNull)
		}
	})

	t.Run("ModerncRollback_ToPureJoss_AndBack", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "from_modernc_rollback.sqlite")

		db := openModerncSQLite(t, dbPath)
		for _, stmt := range []string{
			"PRAGMA journal_mode = DELETE",
			"PRAGMA synchronous = FULL",
			"CREATE TABLE parents (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL UNIQUE, title TEXT NOT NULL, score REAL, note TEXT, payload BLOB)",
			"CREATE INDEX idx_parents_code ON parents(code)",
			"CREATE TABLE children (id INTEGER PRIMARY KEY AUTOINCREMENT, parent_id INTEGER NOT NULL, label TEXT NOT NULL, FOREIGN KEY (parent_id) REFERENCES parents(id) ON DELETE CASCADE)",
			"CREATE TABLE composite_kv (tenant TEXT NOT NULL, k TEXT NOT NULL, val TEXT, PRIMARY KEY (tenant, k))",
		} {
			if _, err := db.Exec(stmt); err != nil {
				db.Close()
				t.Fatalf("seed %q: %v", stmt, err)
			}
		}
		initTitle := "Año nuevo 🎉 'single' \"double\""
		initBlob := []byte{0x00, 0xfe, 0x00, 0x10, 0x7f, 0x80}
		if _, err := db.Exec("INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, NULL, ?)", "r1", initTitle, 2.71828, initBlob); err != nil {
			db.Close()
			t.Fatalf("insert r1: %v", err)
		}
		if _, err := db.Exec("INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, ?, ?)", "r2", "DropMe", -0.5, "gone", []byte{}); err != nil {
			db.Close()
			t.Fatalf("insert r2: %v", err)
		}
		if _, err := db.Exec("INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, NULL, NULL)", "r3", "Zero", 0.0); err != nil {
			db.Close()
			t.Fatalf("insert r3: %v", err)
		}
		if _, err := db.Exec("INSERT INTO children (parent_id, label) VALUES (1, 'stay'), (2, 'remove-with-r2')"); err != nil {
			db.Close()
			t.Fatalf("insert children: %v", err)
		}
		if _, err := db.Exec("INSERT INTO composite_kv (tenant, k, val) VALUES ('a', '1', 'one'), ('a', '2', 'two')"); err != nil {
			db.Close()
			t.Fatalf("insert composite_kv: %v", err)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("close seeded rollback DB: %v", err)
		}

		src := fmt.Sprintf(`
guard (__joss_db_is_connected()) : {
    throw "Failed to connect to rollback DB"
}
__joss_db_execute("PRAGMA foreign_keys = ON", [])
array $ic = __joss_db_query("PRAGMA integrity_check", [])
guard (count($ic) == 1 && strval($ic[0]["integrity_check"]) == "ok") : {
    throw "Initial integrity_check failed"
}
array $fkc = __joss_db_query("PRAGMA foreign_key_check", [])
guard (count($fkc) == 0) : {
    throw "Initial foreign_key_check failed"
}
string $expectedTitle = "Año nuevo 🎉 'single' \"double\""
array $rows = __joss_db_query("SELECT id, code, title, score, note, typeof(payload) AS ptype, hex(payload) AS phex, length(payload) AS plen FROM parents ORDER BY id", [])
guard (count($rows) == 3) : {
    throw "Expected 3 initial rows"
}
guard (strval($rows[0]["title"]) == $expectedTitle && $rows[0]["note"] === null) : {
    throw "Initial row 0 text/null mismatch"
}
guard (strval($rows[0]["ptype"]) == "blob" && strval($rows[0]["phex"]) == "00FE00107F80" && intval($rows[0]["plen"]) == 6) : {
    throw "Initial row 0 BLOB mismatch"
}
float $r0Score = floatval($rows[0]["score"])
guard ($r0Score > 2.71827 && $r0Score < 2.71829) : {
    throw "Initial row 0 REAL mismatch"
}
guard (strval($rows[1]["ptype"]) == "blob" && strval($rows[1]["phex"]) == "" && intval($rows[1]["plen"]) == 0) : {
    throw "Initial row 1 empty BLOB mismatch"
}
guard (strval($rows[2]["ptype"]) == "null" && $rows[2]["plen"] === null) : {
    throw "Initial row 2 NULL BLOB mismatch"
}

string $updatedTitle = "Actualizado ✨ 'ok' \"ya\""
guard (__joss_db_execute("UPDATE parents SET title = ?, score = ?, payload = X'00AA00BB' WHERE code = ?", [$updatedTitle, -9.25, "r1"]) == 1) : {
    throw "Update r1 failed"
}
guard (__joss_db_execute("INSERT INTO parents (code, title, score, note, payload) VALUES (?, ?, ?, ?, X'00010200FF')", ["r4", "AddedByJoss", 42.125, "joss"]) == 1) : {
    throw "Insert r4 failed"
}
guard (__joss_db_execute("DELETE FROM parents WHERE code = ?", ["r2"]) == 1) : {
    throw "Delete r2 failed"
}
array $kids = __joss_db_query("SELECT parent_id, label FROM children ORDER BY id", [])
guard (count($kids) == 1 && intval($kids[0]["parent_id"]) == 1 && strval($kids[0]["label"]) == "stay") : {
    throw "Cascade delete failed on rollback DB"
}
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("integrity=true\n")
%s
echo("SQLITE_PURE_INTEROP_OK\n")
`, sqliteInteropZeroFFIMapsJoss())

		buildAndRunSQLiteInterop(t, dir, "sqlite_pure_rollback", src, []string{"DB=sqlite", "DB_PATH=" + dbPath}, 60*time.Second)

		db = openModerncSQLite(t, dbPath)
		defer db.Close()
		assertModerncIntegrityAndFK(t, db)

		var seq int64
		if err := db.QueryRow("SELECT seq FROM sqlite_sequence WHERE name = 'parents'").Scan(&seq); err != nil {
			t.Fatalf("query sqlite_sequence: %v", err)
		}
		if seq != 4 {
			t.Fatalf("sqlite_sequence(parents) = %d, want 4", seq)
		}

		var title string
		var score float64
		var payload []byte
		if err := db.QueryRow("SELECT title, score, payload FROM parents WHERE code = 'r1'").Scan(&title, &score, &payload); err != nil {
			t.Fatalf("select r1: %v", err)
		}
		if title != "Actualizado ✨ 'ok' \"ya\"" || !bytes.Equal(payload, []byte{0x00, 0xaa, 0x00, 0xbb}) {
			t.Fatalf("r1 mismatch: title=%q payload=%x", title, payload)
		}
		assertFloatNear(t, "r1 score", score, -9.25)

		var r4ID int64
		var r4Title string
		var r4Score float64
		var r4Payload []byte
		if err := db.QueryRow("SELECT id, title, score, payload FROM parents WHERE code = 'r4'").Scan(&r4ID, &r4Title, &r4Score, &r4Payload); err != nil {
			t.Fatalf("select r4: %v", err)
		}
		if r4ID != 4 || r4Title != "AddedByJoss" || !bytes.Equal(r4Payload, []byte{0x00, 0x01, 0x02, 0x00, 0xff}) {
			t.Fatalf("r4 mismatch: id=%d title=%q payload=%x", r4ID, r4Title, r4Payload)
		}
		assertFloatNear(t, "r4 score", r4Score, 42.125)

		var childCount, r2Count int
		if err := db.QueryRow("SELECT COUNT(*) FROM children").Scan(&childCount); err != nil {
			t.Fatalf("count children: %v", err)
		}
		if err := db.QueryRow("SELECT COUNT(*) FROM parents WHERE code = 'r2'").Scan(&r2Count); err != nil {
			t.Fatalf("count r2: %v", err)
		}
		if childCount != 1 || r2Count != 0 {
			t.Fatalf("post-delete state mismatch: childCount=%d r2Count=%d", childCount, r2Count)
		}
	})

	t.Run("ModerncWAL_ToPureJoss_AndBack", func(t *testing.T) {
		dir := t.TempDir()
		srcDB := filepath.Join(dir, "wal_source.sqlite")
		walDB := filepath.Join(dir, "wal_interop.sqlite")

		db := openModerncSQLite(t, srcDB)
		var mode string
		if err := db.QueryRow("PRAGMA journal_mode = WAL").Scan(&mode); err != nil {
			db.Close()
			t.Fatalf("PRAGMA journal_mode = WAL: %v", err)
		}
		if !strings.EqualFold(mode, "wal") {
			db.Close()
			t.Fatalf("journal_mode = %q, want wal", mode)
		}
		if _, err := db.Exec("PRAGMA wal_autocheckpoint = 0"); err != nil {
			db.Close()
			t.Fatalf("PRAGMA wal_autocheckpoint = 0: %v", err)
		}
		if _, err := db.Exec("CREATE TABLE wal_items (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL UNIQUE, title TEXT NOT NULL, score REAL, payload BLOB)"); err != nil {
			db.Close()
			t.Fatalf("create wal_items: %v", err)
		}
		if _, err := db.Exec("INSERT INTO wal_items (code, title, score, payload) VALUES (?, ?, ?, ?)", "w1", "WAL Niño 🌊 'q'", 1.25, []byte{0x00, 0x11, 0x00, 0xff}); err != nil {
			db.Close()
			t.Fatalf("insert w1: %v", err)
		}
		if _, err := db.Exec("INSERT INTO wal_items (code, title, score, payload) VALUES (?, ?, ?, NULL)", "w2", "WAL Null", 0.0); err != nil {
			db.Close()
			t.Fatalf("insert w2: %v", err)
		}

		// Snapshot DB + non-empty -wal before Close() checkpoints and removes -wal.
		copyFileExact(t, srcDB, walDB)
		walBytes := copyFileExact(t, srcDB+"-wal", walDB+"-wal")
		if walBytes <= 0 {
			db.Close()
			t.Fatalf("expected non-empty -wal sidecar file, got %d bytes", walBytes)
		}
		if err := db.Close(); err != nil {
			t.Fatalf("close wal source DB: %v", err)
		}

		src := fmt.Sprintf(`
guard (__joss_db_is_connected()) : {
    throw "Failed to connect to WAL DB"
}
array $rows = __joss_db_query("SELECT id, code, title, score, typeof(payload) AS ptype, hex(payload) AS phex FROM wal_items ORDER BY id", [])
guard (count($rows) == 2) : {
    throw "Expected 2 WAL-committed rows, got " . strval(count($rows))
}
guard (strval($rows[0]["title"]) == "WAL Niño 🌊 'q'" && strval($rows[0]["ptype"]) == "blob" && strval($rows[0]["phex"]) == "001100FF") : {
    throw "WAL row 0 mismatch"
}
float $ws0 = floatval($rows[0]["score"])
guard ($ws0 > 1.24 && $ws0 < 1.26) : {
    throw "WAL row 0 REAL mismatch"
}
guard (strval($rows[1]["code"]) == "w2" && strval($rows[1]["ptype"]) == "null") : {
    throw "WAL row 1 NULL mismatch"
}

guard (__joss_db_execute("UPDATE wal_items SET title = ?, score = ? WHERE code = ?", ["WAL Updated", 7.5, "w1"]) == 1) : {
    throw "WAL update failed"
}
guard (__joss_db_execute("INSERT INTO wal_items (code, title, score, payload) VALUES (?, ?, ?, X'000200FE')", ["w3", "WAL From Joss", -3.25]) == 1) : {
    throw "WAL insert failed"
}
array $ic = __joss_db_query("PRAGMA integrity_check", [])
guard (count($ic) == 1 && strval($ic[0]["integrity_check"]) == "ok") : {
    throw "WAL integrity_check failed in pure-Joss"
}
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("integrity=true\n")
%s
echo("SQLITE_PURE_INTEROP_OK\n")
`, sqliteInteropZeroFFIMapsJoss())

		buildAndRunSQLiteInterop(t, dir, "sqlite_pure_wal", src, []string{"DB=sqlite", "DB_PATH=" + walDB}, 60*time.Second)

		db = openModerncSQLite(t, walDB)
		defer db.Close()
		assertModerncIntegrityAndFK(t, db)

		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM wal_items").Scan(&count); err != nil {
			t.Fatalf("count wal_items: %v", err)
		}
		if count != 3 {
			t.Fatalf("wal_items count = %d, want 3", count)
		}
		var title string
		var score float64
		var payload []byte
		if err := db.QueryRow("SELECT title, score, payload FROM wal_items WHERE code = 'w1'").Scan(&title, &score, &payload); err != nil {
			t.Fatalf("select w1: %v", err)
		}
		if title != "WAL Updated" || !bytes.Equal(payload, []byte{0x00, 0x11, 0x00, 0xff}) {
			t.Fatalf("w1 mismatch: title=%q payload=%x", title, payload)
		}
		assertFloatNear(t, "w1 score", score, 7.5)

		if err := db.QueryRow("SELECT title, score, payload FROM wal_items WHERE code = 'w3'").Scan(&title, &score, &payload); err != nil {
			t.Fatalf("select w3: %v", err)
		}
		if title != "WAL From Joss" || !bytes.Equal(payload, []byte{0x00, 0x02, 0x00, 0xfe}) {
			t.Fatalf("w3 mismatch: title=%q payload=%x", title, payload)
		}
		assertFloatNear(t, "w3 score", score, -3.25)
	})
}

func TestNativeSQLitePureBoundedRSSSoak(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.ToSlash(filepath.Join(dir, "soak_pure.sqlite"))

	src := fmt.Sprintf(`
public func runCycle(string $path, int $iter): void {
    int $h = JossPureSQLiteRegistry::open($path)
    guard ($h > 0) : {
        throw "open failed on iter " . strval($iter)
    }
    try {
        int $ins = JossPureSQLiteRegistry::executeHandle($h, "INSERT INTO soak (label, val, raw) VALUES (?, ?, X'0001FF00')", ["item-" . strval($iter), $iter], true, true, [])
        guard ($ins == 1) : {
            throw "insert failed on iter " . strval($iter)
        }
        array $rows = JossPureSQLiteRegistry::queryHandle($h, "SELECT id, label, val FROM soak WHERE label = ?", ["item-" . strval($iter)], true)
        guard (count($rows) == 1 && intval($rows[0]["val"]) == $iter) : {
            throw "select mismatch on iter " . strval($iter)
        }
        int $upd = JossPureSQLiteRegistry::executeHandle($h, "UPDATE soak SET val = ? WHERE id = ?", [$iter + 1000, intval($rows[0]["id"])], true, true, [])
        guard ($upd == 1) : {
            throw "update failed on iter " . strval($iter)
        }
    } catch ($err) {
        JossPureSQLiteRegistry::close($h)
        throw $err
    }
    guard (JossPureSQLiteRegistry::close($h)) : {
        throw "close failed on iter " . strval($iter)
    }
}

string $dbPath = %q
int $init = JossPureSQLiteRegistry::open($dbPath)
guard ($init > 0) : {
    throw "initial open failed"
}
JossPureSQLiteRegistry::executeHandle($init, "CREATE TABLE soak (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT UNIQUE, val INTEGER, raw BLOB)", [], true, true, [])
guard (JossPureSQLiteRegistry::close($init)) : {
    throw "initial close failed"
}

int $w = 0
while ($w < 5) {
    runCycle($dbPath, $w)
    $w = $w + 1
}
int $rssBefore = Memory::rss()

int $i = 5
while ($i < 45) {
    runCycle($dbPath, $i)
    $i = $i + 1
}
int $rssAfter = Memory::rss()
int $delta = __joss_memory_rss_delta($rssBefore, $rssAfter)
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("integrity=true\n")
%s
echo("rss_delta=" . strval($delta) . "\n")
echo("SQLITE_PURE_INTEROP_OK\n")
`, dbPath, sqliteInteropZeroFFIMapsJoss())

	out := buildAndRunSQLiteInterop(t, dir, "sqlite_pure_soak", src, nil, 90*time.Second)

	var delta int64
	found := false
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "rss_delta=") {
			parsed, err := strconv.ParseInt(strings.TrimPrefix(line, "rss_delta="), 10, 64)
			if err != nil {
				t.Fatalf("invalid rss_delta line %q: %v", line, err)
			}
			delta = parsed
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("missing rss_delta in output: %q", out)
	}
	const maxDelta = 12 * 1024 * 1024
	if delta > maxDelta {
		t.Fatalf("RSS delta %d bytes exceeded limit %d bytes", delta, maxDelta)
	}
	t.Logf("pure-Joss SQLite soak passed: integrity=true rss_delta=%d bytes (limit=%d)", delta, maxDelta)
}
