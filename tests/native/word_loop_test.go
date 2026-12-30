package native_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	backend "github.com/jossecurity/joss/pkg/backend/native"
)

func TestDifferential_WordLoopSelection(t *testing.T) {
	const src = `private func temp(string $name, string $type = "i64"): NativeWireOperand {
    return new NativeWireOperand(5, 0, false, $name, -1, $type)
}
private func lit(int $v): NativeWireOperand { return new NativeWireOperand(1, $v, false, "", -1, "i64") }
private func param(int $v): NativeWireOperand { return new NativeWireOperand(6, 0, false, "param", $v, "i64") }
private func op(string $name, string $dest, array<NativeWireOperand> $args, string $type = "i64"): NativeWireInst {
    return new NativeWireInst($name, $dest, $type, "", "", $args)
}
private func testWire(int $case): bool {
    NativeWireOperand $slot = temp("s", "ptr<i64>")
    NativeWireOperand $scratch = temp("scratch", "ptr<ptr<i64>>")
    NativeWireOperand $history = temp("history", "ptr<i64>")
    array<NativeWireInst> $entry = [
        op("alloca", "s", [], "ptr<i64>"),
        op("alloca", "scratch", [], "ptr<ptr<i64>>"),
        op("alloca", "history", [], "ptr<i64>"),
        op("store", "", [lit(0), $slot], ""),
        op("store", "", [lit(0), $history], "")
    ]
    ($case == 3) ? { $entry[] = op("move", "exposed", [$slot], "ptr<i64>") }
    array<NativeWireBlock> $blocks = [
        new NativeWireBlock("start",$entry,"jump",[],["head"]),
        new NativeWireBlock("head",[op("load","j",[$slot]),op("cmp_lt","cond",[temp("j"),param(0)],"bool")],"branch",[temp("cond","bool")],["addr1","done"]),
        new NativeWireBlock("done",[],"return",[temp("j")],[])
    ]
    int $i = 1
    while ($i <= 2) {
        string $id = strval($i)
        string $next = ($i == 1) ? "addr2" : "tail"
        ($case == 4 && $i == 1) ? { $next = "done" }
        NativeWireOperand $ptr = temp("p" . $id, "ptr<i64>")
        array<NativeWireInst> $work = [
            op("add", "base" . $id, [param($i), temp("j")]),
            op("move", "raw" . $id, [temp("base" . $id)], "ptr<i64>"),
            op("store", "", [temp("raw" . $id, "ptr<i64>"), $scratch], ""),
            op("load", "p" . $id, [$scratch], "ptr<i64>"),
            op("cmp_ge", "lo" . $id, [$ptr, lit(($case == 5) ? 4095 : 4096)], "bool")
        ]
        $blocks[] = new NativeWireBlock("addr" . $id, $work, "branch", [temp("lo" . $id, "bool")], ["align" . $id, "bad" . $id])
        $blocks[] = new NativeWireBlock("align" . $id, [
            op("and", "mask" . $id, [$ptr, lit(($case == 2) ? 15 : 7)]),
            op("cmp_eq", "eq" . $id, [temp("mask" . $id), lit(0)], "bool")
        ], "branch", [temp("eq" . $id, "bool")], [$next, "badalign" . $id])
        NativeWireInst $err = op("throw", "", [new NativeWireOperand(4, 0, false, "error", -1, "string")], "")
        $blocks[] = new NativeWireBlock("bad" . $id,[$err],"unreachable",[],[])
        $blocks[] = new NativeWireBlock("badalign" . $id,[$err],"unreachable",[],[])
        $i++
    }
    array<NativeWireInst> $tail = [op("load", "v", [temp("p1", "ptr<i64>")])]
    NativeWireOperand $written = temp("v")
    // The previous iteration's private value is live only in case 6.
    ($case == 6) ? {
        $tail[] = op("load", "prior", [$history])
        $tail[] = op("add", "sum", [temp("v"), temp("prior")])
        $written = temp("sum")
    }
    $tail[] = op("store", "", [$written, temp("p2", "ptr<i64>")], "")
    $tail[] = op("store", "", [lit(37), $history], "")
    $tail[] = op("add", "inc", [temp("j"), lit(($case == 1) ? 4 : 8)])
    $tail[] = op("store", "", [temp("inc"), $slot], "")
    $blocks[] = new NativeWireBlock("tail", $tail, "jump", [], ["head"])
    NativeWireFunction $fn = new NativeWireFunction("copy","i64",["a","b","c"],$blocks)
    NativeIRSelector $sel = new NativeIRSelector(nativeSysVAMD64ABI("linux"), "aot")
    NativeSelectorResult $result = $sel->selectProgram(new NativeWireProgram([],[$fn]))
    bool $fast = false
    bool $retained = false
    bool $fallback = false
    int $guards = 0
    foreach ($result->functions[1]->blocks as $blk) {
        ($blk->label == "_vs_body") ? { $fast = true }
        foreach ($blk->instructions as $ins) {
            foreach ($ins->operands as $arg) {
                ($arg->kind == 5) ? {
                    ($arg->symbol == "bad1" || $arg->symbol == "bad2" || $arg->symbol == "badalign1" || $arg->symbol == "badalign2") ? { $guards++ }
                    ($blk->label == "tail" && $arg->symbol == "head") ? { $fallback = true }
                }
                ($blk->label == "_vs_body" && $arg->kind == 2 && $arg->imm == 37) ? { $retained = true }
            }
        }
    }
    guard ($guards == 4 && $fallback) : { throw "missing checked path" }
    guard ($retained == ($case == 6)) : { throw "incorrect scratch forwarding" }
    return $fast
}
int $case = 0
while ($case <= 6) {
    print(testWire($case))
    $case++
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr := jitAndAOTStreams(t, wbBuildJossCLI(t), dir)
	if stdout != "true\nfalse\nfalse\nfalse\nfalse\nfalse\ntrue\n" || stderr != "" {
		t.Fatalf("word loop selection (valid, stride, mask, escape, side exit, lower bound, carried slot): %q, %q", stdout, stderr)
	}
}

const wordLoopProbe = `
private func copyWords(int $from, int $to, int $j, int $width): int {
    int $sum = 0
    unsafe {
        while ($j < $width) {
            explicit * int $src = $from + $j
            explicit * int $dst = $to + $j
            int $val = * $src
            (* $dst) = $val + 1
            $sum += $val
            $j += 8
        }
    }
    return $sum
}

private func wordError(int $src, int $dst, int $start, int $limit, string $expected): bool {
    try {
        int $unexpected = copyWords($src, $dst, $start, $limit)
    } catch ($err) {
        return str_contains(strval($err), "JOSS-MEM-011: " . $expected . " pointer dereference")
    }
    return false
}

public func main(): int {
    guard (copyWords(0, 3, 8, 8) == 0) : { return 1 }
    JossRawArena $arena = new JossRawArena(128)
    int $base = $arena->alloc(128)
    defer { $arena->free() }
    guard ($base != 0) : { return 2 }
    JossOS::zeroRaw($base, 128)
    guard (copyWords($base, $base + 8, 0, 89) == 66) : { return 3 }
    guard (copyWords($base + 8, $base, 0, 96) == 78) : { return 4 }
    guard (copyWords($base + 8, $base + 8, -8, 80) == 77) : { return 5 }
    guard (copyWords($base, $base, 0, 1) == 3) : { return 6 }
    int $offset = 4611686018427387904
    guard (copyWords($base - $offset, $base - $offset, $offset, $offset + 16) == 8) : { return 7 }
    guard (wordError(0, 4097, 0, 8, "null")) : { return 8 }
    guard (wordError(4097, 0, 0, 8, "unaligned")) : { return 9 }
    guard (wordError($base, 0, 0, 8, "null")) : { return 10 }
    guard (wordError($base, 4097, 0, 8, "unaligned")) : { return 11 }
    guard (wordError(8, 0, 9223372036854775800, 9223372036854775807, "null")) : { return 12 }
    return 0
}
`

func TestNative_WordLoopSemantics(t *testing.T) {
	target := backend.HostTarget()
	prog := lowerTestProgram(t, wordLoopProbe, "<std/mem/loop_probe.joss>", target, true)
	exe := filepath.Join(t.TempDir(), "loop.exe")
	if _, err := backend.BuildProgram(prog, backend.BuildOptions{Target: target, Backend: backend.BackendNative, OutputPath: exe}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, exe).CombinedOutput(); err != nil || len(out) > 0 {
		t.Fatalf("AOT: %v %q", err, out)
	}
	jit, err := backend.SelectCodeEmitter(target, true).CompileInMemory(prog)
	if err != nil {
		t.Fatal(err)
	}
	defer jit.Free()
	if code, err := jit.Execute(); err != nil || code != 0 {
		t.Fatalf("JIT: %d %v", code, err)
	}
}
