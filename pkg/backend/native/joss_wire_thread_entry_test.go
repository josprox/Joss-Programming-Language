package native

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/jossecurity/joss/pkg/ir"
)

func readWireString(t *testing.T, r *bytes.Reader) string {
	t.Helper()
	var n uint32
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		t.Fatalf("read string length: %v", err)
	}
	b := make([]byte, n)
	if _, err := r.Read(b); err != nil && n > 0 {
		t.Fatalf("read string bytes: %v", err)
	}
	return string(b)
}

func skipWireOperand(t *testing.T, r *bytes.Reader) {
	t.Helper()
	kind, err := r.ReadByte()
	if err != nil {
		t.Fatalf("read operand kind: %v", err)
	}
	_ = readWireString(t, r) // value type
	switch kind {
	case 0: // null
	case 1, 3: // int, float
		if _, err := r.Seek(8, 1); err != nil {
			t.Fatalf("skip 8-byte operand: %v", err)
		}
	case 2: // bool
		if _, err := r.ReadByte(); err != nil {
			t.Fatalf("read bool operand: %v", err)
		}
	case 4, 5, 7, 8: // string, temp, global, fnptr
		_ = readWireString(t, r)
	case 6: // param
		var idx uint32
		if err := binary.Read(r, binary.LittleEndian, &idx); err != nil {
			t.Fatalf("read param index: %v", err)
		}
		_ = readWireString(t, r)
	default:
		t.Fatalf("unknown wire operand kind: %d", kind)
	}
}

func decodeJNB1OpsByFunc(t *testing.T, raw []byte) map[string][]string {
	t.Helper()
	r := bytes.NewReader(raw)
	magic := make([]byte, 4)
	if _, err := r.Read(magic); err != nil || string(magic) != jossWireReqMagic {
		t.Fatalf("bad magic %q: %v", magic, err)
	}
	var version uint32
	if err := binary.Read(r, binary.LittleEndian, &version); err != nil {
		t.Fatalf("read version: %v", err)
	}
	_ = readWireString(t, r) // os
	_ = readWireString(t, r) // arch
	_ = readWireString(t, r) // sinkMode
	if _, err := r.ReadByte(); err != nil {
		t.Fatalf("read guiMode: %v", err)
	}
	var globalCount uint32
	if err := binary.Read(r, binary.LittleEndian, &globalCount); err != nil {
		t.Fatalf("read global count: %v", err)
	}
	for range globalCount {
		_ = readWireString(t, r)
		_ = readWireString(t, r)
	}
	var funcCount uint32
	if err := binary.Read(r, binary.LittleEndian, &funcCount); err != nil {
		t.Fatalf("read func count: %v", err)
	}
	opsByFunc := make(map[string][]string, funcCount)
	for range funcCount {
		name := readWireString(t, r)
		_ = readWireString(t, r) // retType
		var paramCount uint32
		if err := binary.Read(r, binary.LittleEndian, &paramCount); err != nil {
			t.Fatalf("read param count for %s: %v", name, err)
		}
		for range paramCount {
			var idx uint32
			if err := binary.Read(r, binary.LittleEndian, &idx); err != nil {
				t.Fatalf("read param index for %s: %v", name, err)
			}
			_ = readWireString(t, r)
			_ = readWireString(t, r)
		}
		var blockCount uint32
		if err := binary.Read(r, binary.LittleEndian, &blockCount); err != nil {
			t.Fatalf("read block count for %s: %v", name, err)
		}
		var ops []string
		for range blockCount {
			_ = readWireString(t, r) // label
			var instCount uint32
			if err := binary.Read(r, binary.LittleEndian, &instCount); err != nil {
				t.Fatalf("read inst count for %s: %v", name, err)
			}
			for range instCount {
				op := readWireString(t, r)
				ops = append(ops, op)
				_ = readWireString(t, r) // dest
				_ = readWireString(t, r) // destType
				_ = readWireString(t, r) // callee
				_ = readWireString(t, r) // extra
				var argCount uint32
				if err := binary.Read(r, binary.LittleEndian, &argCount); err != nil {
					t.Fatalf("read arg count for %s/%s: %v", name, op, err)
				}
				for range argCount {
					skipWireOperand(t, r)
				}
			}
			_ = readWireString(t, r) // term op
			var termOpCount uint32
			if err := binary.Read(r, binary.LittleEndian, &termOpCount); err != nil {
				t.Fatalf("read term op count for %s: %v", name, err)
			}
			for range termOpCount {
				skipWireOperand(t, r)
			}
			var succCount uint32
			if err := binary.Read(r, binary.LittleEndian, &succCount); err != nil {
				t.Fatalf("read succ count for %s: %v", name, err)
			}
			for range succCount {
				_ = readWireString(t, r)
			}
		}
		opsByFunc[name] = ops
	}
	if r.Len() != 0 {
		t.Fatalf("trailing JNB1 bytes: %d", r.Len())
	}
	return opsByFunc
}

func TestWireSkipsCheckExcAndSourceForThreadEntryFunctions(t *testing.T) {
	prog := ir.NewProgram("thread_entry_exc")

	// Include a throw so trackExc is true for the program.
	thrower := ir.NewFunction("thrower", ir.TypeVoid)
	thrower.EntryBlock.AddInstruction(&ir.ThrowInst{Val: ir.NewConstString("boom")})
	thrower.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(thrower)

	callee := ir.NewFunction("helper", ir.TypeVoid)
	callee.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(callee)

	addCallingFn := func(name string) {
		fn := ir.NewFunction(name, ir.TypeVoid)
		fn.SourceFile = "runtime.joss"
		fn.SourceLine = 12
		fn.EntryBlock.AddInstruction(&ir.CallInst{Callee: "thrower"})
		fn.EntryBlock.AddInstruction(&ir.CallInst{Callee: "helper"})
		fn.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
		prog.AddFunction(fn)
	}

	excluded := []string{
		"__joss_timer_service",
		"__joss_pool_bind",
		"__joss_process_reap",
	}
	for _, name := range excluded {
		addCallingFn(name)
	}
	addCallingFn("__joss_timer_loop")

	raw, err := EncodeJossBackendRequest(prog, Target{OS: "linux", Arch: "amd64"}, "jit", false)
	if err != nil {
		t.Fatalf("EncodeJossBackendRequest: %v", err)
	}
	opsByFunc := decodeJNB1OpsByFunc(t, raw)

	countOp := func(ops []string, target string) int {
		n := 0
		for _, op := range ops {
			if op == target {
				n++
			}
		}
		return n
	}

	for _, name := range excluded {
		ops, ok := opsByFunc[name]
		if !ok {
			t.Fatalf("missing function %s in JNB1 output", name)
		}
		if got := countOp(ops, "call"); got == 0 {
			t.Fatalf("%s: expected call op in %v", name, ops)
		}
		if got := countOp(ops, "check_exc"); got != 0 {
			t.Errorf("%s: got %d check_exc ops, want 0 (ops=%v)", name, got, ops)
		}
		if got := countOp(ops, "source"); got != 0 {
			t.Errorf("%s: got %d source ops, want 0 (ops=%v)", name, got, ops)
		}
	}

	loopOps, ok := opsByFunc["__joss_timer_loop"]
	if !ok {
		t.Fatalf("missing function __joss_timer_loop in JNB1 output")
	}
	if got := countOp(loopOps, "check_exc"); got != 1 {
		t.Errorf("__joss_timer_loop: got %d check_exc ops, want 1 (only after thrower, ops=%v)", got, loopOps)
	}
	if got := countOp(loopOps, "source"); got != 1 {
		t.Errorf("__joss_timer_loop: got %d source ops, want 1 (ops=%v)", got, loopOps)
	}
}

func TestWireExactTransitiveMayThrow(t *testing.T) {
	prog := ir.NewProgram("exact_may_throw")

	safeLeaf := ir.NewFunction("safe_leaf", ir.TypeI64)
	safeLeaf.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(7, ir.TypeI64)})
	prog.AddFunction(safeLeaf)

	safeCaller := ir.NewFunction("safe_caller", ir.TypeI64)
	safeRet := safeCaller.NewTemp(ir.TypeI64, "r")
	safeCaller.EntryBlock.AddInstruction(&ir.CallInst{Dest: safeRet, Callee: "safe_leaf"})
	safeCaller.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: safeRet})
	prog.AddFunction(safeCaller)

	printCaller := ir.NewFunction("print_caller", ir.TypeVoid)
	printCaller.EntryBlock.AddInstruction(&ir.CallInst{Callee: "safe_leaf"})
	printCaller.EntryBlock.AddInstruction(&ir.CallRuntimeInst{Func: "print_i64", Args: []ir.Value{ir.NewConstInt(7, ir.TypeI64)}})
	printCaller.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(printCaller)

	leafThrower := ir.NewFunction("leaf_thrower", ir.TypeVoid)
	leafThrower.EntryBlock.AddInstruction(&ir.ThrowInst{Val: ir.NewConstString("boom")})
	leafThrower.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(leafThrower)

	midThrower := ir.NewFunction("mid_thrower", ir.TypeVoid)
	midThrower.EntryBlock.AddInstruction(&ir.CallInst{Callee: "safe_leaf"})
	midThrower.EntryBlock.AddInstruction(&ir.CallInst{Callee: "leaf_thrower"})
	midThrower.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(midThrower)

	topThrower := ir.NewFunction("top_thrower", ir.TypeVoid)
	topThrower.EntryBlock.AddInstruction(&ir.CallInst{Callee: "mid_thrower"})
	topThrower.EntryBlock.AddInstruction(&ir.CallInst{Callee: "safe_leaf"})
	topThrower.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(topThrower)

	indirectCaller := ir.NewFunction("indirect_caller", ir.TypeVoid)
	fnParam := indirectCaller.AddParam("cb", ir.TypeMixed)
	indirectCaller.EntryBlock.AddInstruction(&ir.CallIndirectInst{CalleeVal: fnParam})
	indirectCaller.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(indirectCaller)

	unknownCaller := ir.NewFunction("unknown_caller", ir.TypeVoid)
	unknownCaller.EntryBlock.AddInstruction(&ir.CallInst{Callee: "external_unknown"})
	unknownCaller.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(unknownCaller)

	pluginCaller := ir.NewFunction("plugin_caller", ir.TypeVoid)
	pluginCaller.EntryBlock.AddInstruction(&ir.CallInst{Callee: "Plugin_call"})
	pluginCaller.EntryBlock.SetTerminator(&ir.ReturnTerminator{})
	prog.AddFunction(pluginCaller)

	raw, err := EncodeJossBackendRequest(prog, Target{OS: "linux", Arch: "amd64"}, "jit", false)
	if err != nil {
		t.Fatalf("EncodeJossBackendRequest: %v", err)
	}
	opsByFunc := decodeJNB1OpsByFunc(t, raw)

	countOp := func(name, target string) int {
		n := 0
		for _, op := range opsByFunc[name] {
			if op == target {
				n++
			}
		}
		return n
	}

	if got := countOp("safe_leaf", "check_exc"); got != 0 {
		t.Errorf("safe_leaf: got %d check_exc, want 0 (%v)", got, opsByFunc["safe_leaf"])
	}
	if got := countOp("safe_caller", "check_exc"); got != 0 {
		t.Errorf("safe_caller: got %d check_exc, want 0 (%v)", got, opsByFunc["safe_caller"])
	}
	if got := countOp("print_caller", "check_exc"); got != 1 {
		t.Errorf("print_caller: got %d check_exc, want 1 (only after unlinked print_i64 chain, got %v)", got, opsByFunc["print_caller"])
	}
	if got := countOp("mid_thrower", "check_exc"); got != 1 {
		t.Errorf("mid_thrower: got %d check_exc, want 1 (%v)", got, opsByFunc["mid_thrower"])
	}
	if got := countOp("top_thrower", "check_exc"); got != 1 {
		t.Errorf("top_thrower: got %d check_exc, want 1 (%v)", got, opsByFunc["top_thrower"])
	}
	if got := countOp("indirect_caller", "check_exc"); got != 1 {
		t.Errorf("indirect_caller: got %d check_exc, want 1 (%v)", got, opsByFunc["indirect_caller"])
	}
	if got := countOp("unknown_caller", "check_exc"); got != 1 {
		t.Errorf("unknown_caller: got %d check_exc, want 1 (%v)", got, opsByFunc["unknown_caller"])
	}
	if got := countOp("plugin_caller", "check_exc"); got != 1 {
		t.Errorf("plugin_caller: got %d check_exc, want 1 (%v)", got, opsByFunc["plugin_caller"])
	}
}

func TestInitialSeedOutBufCap(t *testing.T) {
	cases := []struct {
		reqLen int
		want   int
	}{
		{0, 4 << 20},
		{512 << 10, 4 << 20},
		{3 << 20, 12 << 20},
		{4 << 20, 12 << 20},
		{20 << 20, 32 << 20},
		{100 << 20, 32 << 20},
	}
	for _, tc := range cases {
		if got := initialSeedOutBufCap(tc.reqLen); got != tc.want {
			t.Errorf("initialSeedOutBufCap(%d) = %d, want %d", tc.reqLen, got, tc.want)
		}
	}
}
