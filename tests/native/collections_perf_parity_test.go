package native_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollections_ArraysParityAndEdgeCases(t *testing.T) {
	const paritySrc = `
public class ArrHolder {
    public array<int> $ints = []
    public static array<float> $floats = []
    public func makeBools(): array<bool> {
        return []
    }
}

public class ArrBox {
    public string $label = ""
    public func Init(string $label): void {
        $this->label = $label
    }
}

public func mutateRefArray(ref array $a): void {
    $a[0] = $a[0] + 100
    $a[] = 999
}

    // Empty typed collections
    array<int> $emptyInt = []
    array<float> $emptyFloat = []
    array<bool> $emptyBool = []
    array $emptyUntyped = []
    var $holder = new ArrHolder()
    array<bool> $retBools = $holder->makeBools()
    print(count($emptyInt))
    print(count($emptyFloat))
    print(count($emptyBool))
    print(count($emptyUntyped))
    print(count($holder->ints))
    print(count(ArrHolder::$floats))
    print(count($retBools))
    print(array_pop($emptyInt) == null)

    // Sequential write, growth, paired read-modify-write, random read, last index
    array<int> $nums = []
    int $i = 0
    while ($i < 200) {
        $nums[] = $i * 3
        $i++
    }
    $i = 0
    while ($i < 200) {
        $nums[$i] = $nums[$i] + 1
        $i++
    }
    int $randSum = 0
    $i = 0
    while ($i < 50) {
        int $idx = ($i * 37 + 13) % 200
        $randSum = $randSum + $nums[$idx]
        $i++
    }
    print(count($nums))
    print($nums[0])
    print($nums[199])
    print($randSum)
    print(array_pop($nums))
    print(count($nums))

    // Copy semantics via push()
    array<int> $orig = [1, 2, 3]
    array<int> $copied = $orig->push(4, 5)
    $copied[0] = 88
    print($orig[0])
    print(count($orig))
    print($copied[0])
    print($copied[4])
    print(count($copied))

    // ref mutation and aliasing
    array $refArr = [5, 6]
    mutateRefArray(ref $refArr)
    print($refArr[0])
    print($refArr[2])
    print(count($refArr))

    // Scalar float/bool/decimal precision
    array<decimal> $decs = [0.1m, 0.2m, 0.3m]
    print(sum($decs))
    array<float> $floats = [1.5, 2.25]
    $floats[] = 3.125
    print(count($floats))
    print($floats[0] + $floats[1] + $floats[2] == 6.875)
    array<bool> $flags = [true, false, true]
    print($flags[0])
    print($flags[1])
    print($flags[2])

    // Exception unwinding preserves valid collection state
    array<int> $safe = [7, 8, 9]
    bool $caught = false
    try {
        $safe[1] = 80
        throw "boom-arr"
    } catch ($e) {
        $caught = (strval($e) == "boom-arr")
    }
    print($caught)
    print($safe[1])
    print(count($safe))

    // Dynamic mixed array holding integers then heap objects
    mixed $dyn = [1, 2, 3]
    $dyn[] = new ArrBox("kept-obj")
    $dyn[] = "kept-str"
    ArrBox $b = $dyn[3]
    print($b->label)
    print($dyn[4])
`
	want, ok, detail := runInterpreter(t, paritySrc)
	if !ok {
		t.Fatalf("interpreter failed: %s", detail)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(paritySrc), 0o600); err != nil {
		t.Fatal(err)
	}
	nativeOut, nativeErr := jitAndAOTStreams(t, wbBuildJossCLI(t), dir)
	if nativeErr != "" {
		t.Fatalf("unexpected native stderr: %q", nativeErr)
	}
	if strings.TrimSpace(nativeOut) != strings.TrimSpace(want) {
		t.Fatalf("array parity mismatch\ngot:\n%s\nwant:\n%s", nativeOut, want)
	}

	// GC root preservation, scalar-to-mixed aliasing, and allocation telemetry (JIT & AOT).
	const gcSrc = `
public class RootObj {
    public string $name = ""
    public int $id = 0
    public func Init(string $name, int $id): void {
        $this->name = $name
        $this->id = $id
    }
}

public func main(): int {
    int $n = 256
    var $s0 = Memory::gcStats()
    array<int> $scalars = []
    int $i = 0
    while ($i < $n) {
        $scalars[] = $i * 11
        $i++
    }
    var $s1 = Memory::gcStats()
    int $arrAllocs = $s1["total_allocs"] - $s0["total_allocs"]
    int $arrBytes = $s1["bytes_allocated"] - $s0["bytes_allocated"]

    // Alias an array<int> into mixed, store heap pointers, then force GC while
    // generating garbage so leaf-flag clearing is exercised under collection.
    array<int> $promoted = [1, 2, 3, 4]
    mixed $alias = $promoted
    $alias[] = new RootObj("survivor", 42)
    $alias[] = "heap-" . strval(777)

    array<string> $strs = []
    array<RootObj> $objs = []
    $i = 0
    while ($i < 64) {
        $strs[] = "item-" . strval($i)
        $objs[] = new RootObj("obj-" . strval($i), $i)
        $i++
    }
    $i = 0
    while ($i < 300) {
        string $trash = "garbage-" . strval($i) . "-" . strval($i * 17)
        RootObj $tmp = new RootObj($trash, $i)
        $i++
    }
    Memory::gcCollect()

    int $sum = 0
    $i = 0
    while ($i < $n) {
        $sum = $sum + $scalars[$i]
        $i++
    }
    RootObj $surv = $alias[4]
    print($sum)
    print($surv->name)
    print($surv->id)
    print($alias[5])
    print($strs[63])
    print($objs[32]->name)
    print($objs[32]->id)

    // Sparse OOB write & capacity growth + negative / OOB read (JIT & AOT)
    array<int> $sparse = [10, 20]
    $sparse[40] = 77
    print(count($sparse))
    print($sparse[40])
    print($sparse[1])
    print($sparse[39])
    print($sparse[-1])
    print($sparse[999])
    print("ARR_STATS:" . strval($arrAllocs) . ":" . strval($arrBytes))
    return 0
}
`
	gcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(gcDir, "main.joss"), []byte(gcSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	gcOut, gcErr := jitAndAOTStreams(t, wbBuildJossCLI(t), gcDir)
	if gcErr != "" {
		t.Fatalf("unexpected gc stderr: %q", gcErr)
	}
	lines := strings.Split(strings.TrimSpace(gcOut), "\n")
	wantPrefix := []string{"359040", "survivor", "42", "heap-777", "item-63", "obj-32", "32", "41", "77", "20", "0", "0", "0"}
	if len(lines) != len(wantPrefix)+1 {
		t.Fatalf("unexpected gc output lines (%d): %q", len(lines), gcOut)
	}
	for i, w := range wantPrefix {
		if lines[i] != w {
			t.Fatalf("gc line %d: got %q, want %q (full output:\n%s)", i, lines[i], w, gcOut)
		}
	}
	t.Logf("array<int> n=256 %s", lines[len(wantPrefix)])
}

func TestCollections_MapsStringsAndBufferParity(t *testing.T) {
	const mapSrc = `
public func mutateRefMap(ref map $m): void {
    $m["ref_added"] = 321
    $m["k0"] = 1000
}

    // Empty map
    map<string, int> $empty = {}
    print(count($empty))
    print(array_key_exists("missing", $empty))

    // Sorted small map (<= 16 entries) -> hash map (> 16 entries)
    map<string, int> $m = {}
    int $i = 0
    while ($i < 16) {
        $m["k" . strval($i)] = $i + 1
        $i++
    }
    print(count($m))
    print($m["k0"])
    print($m["k15"])
    print(array_key_exists("k16", $m))

    // Cross into hash table capacity (32 -> 64 -> 128)
    while ($i < 80) {
        $m["k" . strval($i)] = $i + 1
        $i++
    }
    $m["k10"] = 555
    print(count($m))
    print($m["k10"])
    print($m["k79"])
    print(array_key_exists("k42", $m))
    print(array_key_exists("nope", $m))

    // Random lookups & deletes across tombstone / rehash boundaries (cap >> 2)
    int $hitSum = 0
    $i = 0
    while ($i < 40) {
        int $idx = ($i * 19 + 7) % 80
        $hitSum = $hitSum + $m["k" . strval($idx)]
        $i++
    }
    print($hitSum)

    // Delete down past cap >> 2 rehash threshold, then re-insert
    $i = 0
    while ($i < 60) {
        map_delete($m, "k" . strval($i))
        $i++
    }
    print(count($m))
    print(array_key_exists("k0", $m))
    print(array_key_exists("k70", $m))
    $m["k0"] = 777
    $m["k5"] = 888
    print($m["k0"])
    print($m["k5"])
    print(count($m))

    // Long keys sharing > 32-byte prefix and differing only in the tail
    string $prefix = str_repeat("abcdefgh", 10)
    string $longA = $prefix . "TAIL_ONE_123456"
    string $longB = $prefix . "TAIL_TWO_123456"
    $m[$longA] = 1111
    $m[$longB] = 2222
    print($m[$longA])
    print($m[$longB])
    print($longA == $longB)

    // ref mutation & exception unwinding
    map $rm = {"k0": 1}
    mutateRefMap(ref $rm)
    print($rm["k0"])
    print($rm["ref_added"])
    bool $caught = false
    try {
        $rm["inside_try"] = 9
        throw "boom-map"
    } catch ($e) {
        $caught = (strval($e) == "boom-map")
    }
    print($caught)
    print($rm["inside_try"])

    // Decimal precision in map values
    map<string, decimal> $dm = {"a": 0.1m, "b": 0.2m}
    print($dm["a"] + $dm["b"])

    // Binary keys with embedded NUL bytes (distinct hashes & comparisons)
    string $binA = urldecode("key%00alpha")
    string $binB = urldecode("key%00bravo")
    string $binLongA = $prefix . urldecode("%00X")
    string $binLongB = $prefix . urldecode("%00Y")
    map<string, int> $bm = {}
    $bm[$binA] = 101
    $bm[$binB] = 202
    $bm[$binLongA] = 303
    $bm[$binLongB] = 404
    print($bm[$binA])
    print($bm[$binB])
    print($bm[$binLongA])
    print($bm[$binLongB])
    print($binA == $binB)
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(mapSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	want, ok, detail := runInterpreter(t, mapSrc)
	if !ok {
		t.Fatalf("interpreter failed: %s", detail)
	}
	nativeOut, nativeErr := jitAndAOTStreams(t, wbBuildJossCLI(t), dir)
	if nativeErr != "" {
		t.Fatalf("unexpected native stderr: %q", nativeErr)
	}
	if strings.TrimSpace(nativeOut) != strings.TrimSpace(want) {
		t.Fatalf("map parity mismatch\ngot:\n%s\nwant:\n%s", nativeOut, want)
	}

	// ByteBuffer, unaligned/long string compare/concat, GC roots, and map alloc telemetry (JIT & AOT).
	const nativeOnlySrc = `
public func main(): int {
    // JossBuffer (ByteBuffer owner) operations across growth boundaries and arbitrary byte offsets
    var $buf = new JossBuffer(4)
    $buf->appendByte(65)
    $buf->appendByte(66)
    $buf->appendByte(0)
    $buf->appendByte(255)
    $buf->appendString("0123456789abcdef")
    $buf->appendSlice("XYZ_SLICE_END", 4, 5)
    $buf->set(1, 90)
    print($buf->len())
    print($buf->get(0))
    print($buf->get(1))
    print($buf->get(2))
    print($buf->get(3))
    string $snap = $buf->toString()
    $buf->reset()
    print($buf->len())
    $buf->free()
    print(__joss_binary_length($snap))
    print(__joss_string_byte_at($snap, 1))
    print(__joss_string_byte_at($snap, 20))

    // Unaligned string comparison and concatenation across word boundaries
    string $base = "0123456789abcdefghijklmnopqrstuvwxyz"
    string $s1 = substr($base, 1, 27)
    string $s2 = substr($base, 1, 27)
    string $s3 = substr($base, 2, 27)
    print($s1 == $s2)
    print($s1 == $s3)
    print($s1 < $s3)
    print(strlen($s1 . $s3))

    // Map allocation telemetry + delete-to-zero + GC survival
    int $n = 128
    var $m0 = Memory::gcStats()
    map<string, string> $live = {}
    int $i = 0
    while ($i < $n) {
        $live["entry_" . strval($i)] = "val_" . strval($i * 3)
        $i++
    }
    var $m1 = Memory::gcStats()
    int $mapAllocs = $m1["total_allocs"] - $m0["total_allocs"]
    int $mapBytes = $m1["bytes_allocated"] - $m0["bytes_allocated"]

    // Delete-to-zero path and re-insert
    map<string, int> $tmpMap = {}
    $i = 0
    while ($i < 24) {
        $tmpMap["t" . strval($i)] = $i
        $i++
    }
    $i = 0
    while ($i < 24) {
        map_delete($tmpMap, "t" . strval($i))
        $i++
    }
    print(count($tmpMap))
    $tmpMap["reborn"] = 55
    print($tmpMap["reborn"])

    // GC pressure while keeping $live map alive
    $i = 0
    while ($i < 300) {
        string $g = "discard_" . strval($i) . "_" . $base
        $i++
    }
    Memory::gcCollect()
    print(count($live))
    print($live["entry_0"])
    print($live["entry_64"])
    print($live["entry_127"])
    print("MAP_STATS:" . strval($mapAllocs) . ":" . strval($mapBytes))
    return 0
}
`
	bufDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(bufDir, "main.joss"), []byte(nativeOnlySrc), 0o600); err != nil {
		t.Fatal(err)
	}
	bufOut, bufErr := jitAndAOTStreams(t, wbBuildJossCLI(t), bufDir)
	if bufErr != "" {
		t.Fatalf("unexpected buffer/map stderr: %q", bufErr)
	}
	lines := strings.Split(strings.TrimSpace(bufOut), "\n")
	wantLines := []string{
		"25", "65", "90", "0", "255", "0", "25", "90", "83",
		"true", "false", "true", "54",
		"0", "55",
		"128", "val_0", "val_192", "val_381",
	}
	if len(lines) != len(wantLines)+1 {
		t.Fatalf("unexpected buffer/map output lines (%d): %q", len(lines), bufOut)
	}
	for i, w := range wantLines {
		if lines[i] != w {
			t.Fatalf("line %d: got %q, want %q (full output:\n%s)", i, lines[i], w, bufOut)
		}
	}
	t.Logf("map<string,string> n=128 %s", lines[len(wantLines)])
}
