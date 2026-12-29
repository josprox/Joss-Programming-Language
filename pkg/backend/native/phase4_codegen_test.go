package native

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"github.com/jossecurity/joss/pkg/ir"
)

func hasAMD64IDivR11(text []byte) bool {
	return bytes.Contains(text, []byte{0x49, 0xf7, 0xfb})
}

func hasARM64SDiv(text []byte) bool {
	for pos := 0; pos+4 <= len(text); pos += 4 {
		if binary.LittleEndian.Uint32(text[pos:])&0xffe0fc00 == 0x9ac00c00 {
			return true
		}
	}
	return false
}

func TestPhase4_ConstantDivModCodegenSelection(t *testing.T) {
	cases := []struct {
		divisor    int64
		wantHasDiv bool
	}{
		{2147483646, true},
		{2147483647, false},
		{2147483648, false},
		{4096, false},
		{4097, true},
		{10, false},
		{1000000007, false},
	}
	for _, arch := range []string{"amd64", "arm64"} {
		for _, op := range []ir.Opcode{ir.OpDiv, ir.OpMod} {
			for _, tc := range cases {
				p := ir.NewProgram("divmod_sel")
				fn := ir.NewFunction("main", ir.TypeI64)
				p.AddFunction(fn)
				x := fn.AddParam("x", ir.TypeI64)
				res := fn.NewTemp(ir.TypeI64, "res")
				fn.EntryBlock.AddInstruction(&ir.BinaryInst{
					Op:    op,
					Dest:  res,
					Left:  x,
					Right: ir.NewConstInt(tc.divisor, ir.TypeI64),
				})
				fn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: res})

				img, err := NewJossNativeBackend(Target{OS: "linux", Arch: arch}, false).CompileJITWireImage(p)
				if err != nil {
					t.Fatalf("%s %s %d: %v", arch, op, tc.divisor, err)
				}
				gotDiv := hasAMD64IDivR11(img.Text)
				if arch == "arm64" {
					gotDiv = hasARM64SDiv(img.Text)
				}
				if gotDiv != tc.wantHasDiv {
					t.Errorf("%s %s divisor %d: hasDiv=%v, want %v", arch, op, tc.divisor, gotDiv, tc.wantHasDiv)
				}
				if arch == "amd64" && op == ir.OpMod && tc.divisor == 4096 {
					// Must use immediate SAR rax, 63 (48 c1 f8 3f), not mov cl, r11; sar rax, cl (48 d3 f8).
					if !bytes.Contains(img.Text, []byte{0x48, 0xc1, 0xf8, 0x3f}) {
						t.Errorf("amd64 mod 4096 missing immediate sar rax, 63")
					}
					if bytes.Contains(img.Text, []byte{0x48, 0xd3, 0xf8}) {
						t.Errorf("amd64 mod 4096 still emits variable shift sar rax, cl")
					}
				}
			}
		}
	}
}

func TestPhase4_ConstantDivModExhaustiveJIT(t *testing.T) {
	divisors := []int64{
		1, 2, 3, 5, 6, 7, 8, 10, 11, 12, 13, 15, 24, 60, 100, 365, 1000, 3600,
		4096, 4097, 10000, 86400, 1000000, 1000000007, 1000000009,
		2147483646, 2147483647, 2147483648, 1 << 62,
	}
	for _, op := range []ir.Opcode{ir.OpDiv, ir.OpMod} {
		for _, d := range divisors {
			p := ir.NewProgram("divmod_exec")
			fn := ir.NewFunction("compute", ir.TypeI64)
			p.AddFunction(fn)
			x := fn.AddParam("x", ir.TypeI64)
			res := fn.NewTemp(ir.TypeI64, "res")
			fn.EntryBlock.AddInstruction(&ir.BinaryInst{
				Op:    op,
				Dest:  res,
				Left:  x,
				Right: ir.NewConstInt(d, ir.TypeI64),
			})
			fn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: res})

			// Collect edge dividends for this divisor.
			dividends := []int64{
				0, 1, -1, 2, -2,
				d - 1, d, d + 1,
				-d + 1, -d, -d - 1,
				1 << 31, -(1 << 31),
				1 << 32, -(1 << 32),
				1 << 62, -(1 << 62),
				math.MaxInt64, math.MinInt64,
			}
			if d <= (1 << 62) {
				dividends = append(dividends, 2*d-1, 2*d, 2*d+1, -2*d+1, -2*d, -2*d-1)
			}
			km := math.MaxInt64 / d
			for step := int64(0); step <= 2; step++ {
				k := km - step
				if k < 1 {
					break
				}
				base := k * d
				for _, off := range []int64{-1, 0, 1} {
					if off <= math.MaxInt64-base {
						v := base + off
						if v > 0 {
							dividends = append(dividends, v, -v)
						}
					}
				}
			}

			// Emit one main that returns index+1 of first mismatch, or 0 if all match.
			mainFn := ir.NewFunction("main", ir.TypeI64)
			p.AddFunction(mainFn)
			cur := mainFn.EntryBlock
			for i, dv := range dividends {
				var want int64
				if op == ir.OpDiv {
					want = dv / d
				} else {
					want = dv % d
				}
				got := mainFn.NewTemp(ir.TypeI64, "got")
				cur.AddInstruction(&ir.CallInst{Dest: got, Callee: "compute", Args: []ir.Value{ir.NewConstInt(dv, ir.TypeI64)}})
				eq := mainFn.NewTemp(ir.TypeBool, "eq")
				cur.AddInstruction(&ir.CompareInst{Dest: eq, Op: ir.OpCmpEq, Left: got, Right: ir.NewConstInt(want, ir.TypeI64)})
				next := mainFn.NewBlock("ok")
				bad := mainFn.NewBlock("bad")
				next.Predecessors = []*ir.BasicBlock{cur}
				bad.Predecessors = []*ir.BasicBlock{cur}
				cur.SetTerminator(&ir.BranchTerminator{Cond: eq, TrueBlock: next, FalseBlock: bad})
				bad.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(int64(i+1), ir.TypeI64)})
				cur = next
			}
			cur.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})

			if err := ir.NewVerifier().Verify(p); err != nil {
				t.Fatalf("verify %s %d: %v", op, d, err)
			}
			exe, err := SelectCodeEmitter(HostTarget(), true).CompileInMemory(p)
			if err != nil {
				t.Fatalf("compile %s %d: %v", op, d, err)
			}
			code, err := exe.Execute()
			exe.Free()
			if err != nil || code != 0 {
				var badVal int64
				if code > 0 && code-1 < len(dividends) {
					badVal = dividends[code-1]
				}
				t.Fatalf("%s divisor=%d mismatch at case %d (dividend=%d): err=%v", op, d, code, badVal, err)
			}
		}
	}
}

func TestPhase4_ImmediateALUAndShiftsJIT(t *testing.T) {
	type aluCase struct {
		op   ir.Opcode
		x, y int64
		flip bool
		want int64
	}
	cases := []aluCase{
		{ir.OpAdd, 10, 0, false, 10},
		{ir.OpAdd, 10, 127, false, 137},
		{ir.OpAdd, 10, -128, false, -118},
		{ir.OpAdd, 10, 100000, true, 100010},
		{ir.OpAdd, 10, 1 << 40, false, (1 << 40) + 10},
		{ir.OpAdd, 10, -(1 << 40), true, -(1 << 40) + 10},
		{ir.OpSub, 10, 0, false, 10},
		{ir.OpSub, 10, -128, false, 138},
		{ir.OpSub, 10, 2147483647, false, -2147483637},
		{ir.OpSub, 10, -(1 << 40), false, (1 << 40) + 10},
		{ir.OpMul, -7, 0, false, 0},
		{ir.OpMul, -7, 1, false, -7},
		{ir.OpMul, -7, 127, true, -889},
		{ir.OpMul, 123, 48271, false, 123 * 48271},
		{ir.OpMul, 5, 1 << 40, true, 5 << 40},
		{ir.OpAnd, -1, 0, false, 0},
		{ir.OpAnd, 0xff0f, 4095, false, 0xf0f},
		{ir.OpAnd, -1, (1 << 62) - 1, true, (1 << 62) - 1},
		{ir.OpOr, 8, 5, true, 13},
		{ir.OpOr, 1, 1 << 40, false, (1 << 40) | 1},
		{ir.OpXor, 0xff, 0x0f, false, 0xf0},
		{ir.OpXor, 1, 1 << 40, true, (1 << 40) | 1},
		{ir.OpShl, 3, 0, false, 3},
		{ir.OpShl, 3, 1, false, 6},
		{ir.OpShl, 3, 65, false, 6},
		{ir.OpShr, -9, 0, false, -9},
		{ir.OpShr, -9, 1, false, -5},
		{ir.OpShr, -9, 65, false, -5},
		{ir.OpShr, -9, -1, false, -1},
	}

	p := ir.NewProgram("imm_alu")
	mainFn := ir.NewFunction("main", ir.TypeI64)
	p.AddFunction(mainFn)
	cur := mainFn.EntryBlock
	for i, tc := range cases {
		fn := ir.NewFunction("f", ir.TypeI64)
		// Unique function name per case so parameter is dynamic.
		fn.Name = "f_" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		p.AddFunction(fn)
		param := fn.AddParam("x", ir.TypeI64)
		dest := fn.NewTemp(ir.TypeI64, "d")
		var left, right ir.Value = param, ir.NewConstInt(tc.y, ir.TypeI64)
		if tc.flip {
			left, right = right, left
		}
		fn.EntryBlock.AddInstruction(&ir.BinaryInst{Op: tc.op, Dest: dest, Left: left, Right: right})
		fn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: dest})

		got := mainFn.NewTemp(ir.TypeI64, "got")
		cur.AddInstruction(&ir.CallInst{Dest: got, Callee: fn.Name, Args: []ir.Value{ir.NewConstInt(tc.x, ir.TypeI64)}})
		eq := mainFn.NewTemp(ir.TypeBool, "eq")
		cur.AddInstruction(&ir.CompareInst{Dest: eq, Op: ir.OpCmpEq, Left: got, Right: ir.NewConstInt(tc.want, ir.TypeI64)})
		next := mainFn.NewBlock("ok")
		bad := mainFn.NewBlock("bad")
		next.Predecessors = []*ir.BasicBlock{cur}
		bad.Predecessors = []*ir.BasicBlock{cur}
		cur.SetTerminator(&ir.BranchTerminator{Cond: eq, TrueBlock: next, FalseBlock: bad})
		bad.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(int64(i+1), ir.TypeI64)})
		cur = next
	}
	cur.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	if err := ir.NewVerifier().Verify(p); err != nil {
		t.Fatal(err)
	}
	exe, err := SelectCodeEmitter(HostTarget(), true).CompileInMemory(p)
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Free()
	if code, err := exe.Execute(); err != nil || code != 0 {
		t.Fatalf("imm ALU mismatch at case %d: err=%v", code, err)
	}
}

func TestPhase4_BranchFusionWideCmpAndFallthrough(t *testing.T) {
	// Verify single-use cmp+branch avoids setcc on AMD64 and handles >int32 immediates.
	for _, arch := range []string{"amd64", "arm64"} {
		p := ir.NewProgram("fusion")
		fn := ir.NewFunction("main", ir.TypeI64)
		p.AddFunction(fn)
		x := fn.AddParam("x", ir.TypeI64)
		y := fn.AddParam("y", ir.TypeI64)
		c := fn.NewTemp(ir.TypeBool, "c")
		fn.EntryBlock.AddInstruction(&ir.CompareInst{Op: ir.OpCmpLt, Dest: c, Left: x, Right: y})
		yes, no := fn.NewBlock("yes"), fn.NewBlock("no")
		yes.Predecessors = []*ir.BasicBlock{fn.EntryBlock}
		no.Predecessors = []*ir.BasicBlock{fn.EntryBlock}
		fn.EntryBlock.SetTerminator(&ir.BranchTerminator{Cond: c, TrueBlock: yes, FalseBlock: no})
		yes.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(1, ir.TypeI64)})
		no.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(2, ir.TypeI64)})
		img, err := NewJossNativeBackend(Target{OS: "linux", Arch: arch}, false).CompileJITWireImage(p)
		if err != nil {
			t.Fatalf("%s: %v", arch, err)
		}
		if arch == "amd64" && bytes.Contains(img.Text, []byte{0x0f, 0x9c}) {
			t.Errorf("amd64 emitted setl (0f 9c) instead of fusing cmp+jcc")
		}
		if arch == "arm64" {
			for pos := 0; pos+4 <= len(img.Text); pos += 4 {
				w := binary.LittleEndian.Uint32(img.Text[pos:])
				if w&0xffe00fe0 == 0x9a9f07e0 { // csinc Xd, xzr, xzr, cond (cset)
					t.Errorf("arm64 emitted cset instead of fusing cmp+b.cond")
				}
			}
		}
	}

	// Execute wide >int32 immediate compare+branch in JIT.
	p := ir.NewProgram("wide_cmp")
	fn := ir.NewFunction("check", ir.TypeI64)
	p.AddFunction(fn)
	x := fn.AddParam("x", ir.TypeI64)
	c := fn.NewTemp(ir.TypeBool, "c")
	big := int64(1) << 40
	fn.EntryBlock.AddInstruction(&ir.CompareInst{Op: ir.OpCmpGt, Dest: c, Left: x, Right: ir.NewConstInt(big, ir.TypeI64)})
	yes, no := fn.NewBlock("yes"), fn.NewBlock("no")
	yes.Predecessors = []*ir.BasicBlock{fn.EntryBlock}
	no.Predecessors = []*ir.BasicBlock{fn.EntryBlock}
	fn.EntryBlock.SetTerminator(&ir.BranchTerminator{Cond: c, TrueBlock: yes, FalseBlock: no})
	yes.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(1, ir.TypeI64)})
	no.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})

	mainFn := ir.NewFunction("main", ir.TypeI64)
	p.AddFunction(mainFn)
	r1 := mainFn.NewTemp(ir.TypeI64, "r1")
	r2 := mainFn.NewTemp(ir.TypeI64, "r2")
	r3 := mainFn.NewTemp(ir.TypeI64, "r3")
	sum1 := mainFn.NewTemp(ir.TypeI64, "sum1")
	sum2 := mainFn.NewTemp(ir.TypeI64, "sum2")
	sum3 := mainFn.NewTemp(ir.TypeI64, "sum3")
	mainFn.EntryBlock.AddInstruction(&ir.CallInst{Dest: r1, Callee: "check", Args: []ir.Value{ir.NewConstInt(big+1, ir.TypeI64)}})
	mainFn.EntryBlock.AddInstruction(&ir.CallInst{Dest: r2, Callee: "check", Args: []ir.Value{ir.NewConstInt(big, ir.TypeI64)}})
	mainFn.EntryBlock.AddInstruction(&ir.CallInst{Dest: r3, Callee: "check", Args: []ir.Value{ir.NewConstInt(-big, ir.TypeI64)}})
	mainFn.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpMul, Dest: sum1, Left: r1, Right: ir.NewConstInt(100, ir.TypeI64)})
	mainFn.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: sum2, Left: sum1, Right: r2})
	mainFn.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: sum3, Left: sum2, Right: r3})
	mainFn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: sum3})
	exe, err := SelectCodeEmitter(HostTarget(), true).CompileInMemory(p)
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Free()
	if code, err := exe.Execute(); err != nil || code != 100 {
		t.Fatalf("wide cmp+branch got %d (%v), want 100", code, err)
	}
}

func TestPhase4_LiveInAtFirstCallOfReorderedBlock(t *testing.T) {
	p := ir.NewProgram("live_in")
	leaf := ir.NewFunction("leaf", ir.TypeI64)
	p.AddFunction(leaf)
	x := leaf.AddParam("x", ir.TypeI64)
	y := leaf.AddParam("y", ir.TypeI64)
	z := leaf.NewTemp(ir.TypeI64, "z")
	leaf.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: z, Left: x, Right: y})
	leaf.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: z})

	// The definition dominates the use but comes later in layout order.
	// At the first instruction of use, kept is live before the call.
	fn := ir.NewFunction("main", ir.TypeI64)
	p.AddFunction(fn)
	use, def := fn.NewBlock("use"), fn.NewBlock("def")
	fn.EntryBlock.SetTerminator(&ir.JumpTerminator{Target: def})
	def.Predecessors = []*ir.BasicBlock{fn.EntryBlock}
	kept := fn.NewTemp(ir.TypeI64, "kept")
	def.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: kept, Left: ir.NewConstInt(40, ir.TypeI64), Right: ir.NewConstInt(2, ir.TypeI64)})
	def.SetTerminator(&ir.JumpTerminator{Target: use})
	use.Predecessors = []*ir.BasicBlock{def}
	result := fn.NewTemp(ir.TypeI64, "result")
	use.AddInstruction(&ir.CallInst{Dest: result, Callee: "leaf", Args: []ir.Value{ir.NewConstInt(3, ir.TypeI64), ir.NewConstInt(4, ir.TypeI64)}})
	total := fn.NewTemp(ir.TypeI64, "total")
	use.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: total, Left: kept, Right: result})
	use.SetTerminator(&ir.ReturnTerminator{Val: total})
	if err := ir.NewVerifier().Verify(p); err != nil {
		t.Fatal(err)
	}
	exe, err := SelectCodeEmitter(HostTarget(), true).CompileInMemory(p)
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Free()
	if code, err := exe.Execute(); err != nil || code != 49 {
		t.Fatalf("live-in across call got %d (%v), want 49", code, err)
	}
}

func TestPhase4_Win64NonvolatileIndexRegisters(t *testing.T) {
	p := ir.NewProgram("win64_nonvolatile")
	fn := ir.NewFunction("main", ir.TypeI64)
	p.AddFunction(fn)
	// Nine overlapping values fill the two volatile and seven nonvolatile
	// registers available to the Win64 allocator.
	var values []ir.Value
	for i := int64(0); i < 9; i++ {
		v := fn.NewTemp(ir.TypeI64, "v")
		fn.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: v, Left: ir.NewConstInt(i, ir.TypeI64), Right: ir.NewConstInt(1, ir.TypeI64)})
		values = append(values, v)
	}
	sum := values[0]
	for _, v := range values[1:] {
		s := fn.NewTemp(ir.TypeI64, "sum")
		fn.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: s, Left: sum, Right: v})
		sum = s
	}
	fn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: sum})
	if err := ir.NewVerifier().Verify(p); err != nil {
		t.Fatal(err)
	}
	img, err := NewJossNativeBackend(Target{OS: "windows", Arch: "amd64"}, false).compileViaWire(p, "aot")
	if err != nil {
		t.Fatal(err)
	}
	body := phase4BlockBody(t, img, "fn_main")
	// A store to [rbp + disp8] must have a matching reload from that slot.
	for reg, modRM := range map[string]byte{"rsi": 0x75, "rdi": 0x7d} {
		pos := bytes.Index(body, []byte{0x48, 0x89, modRM})
		if pos < 0 || pos+4 > len(body) || !bytes.Contains(body[pos+4:], []byte{0x48, 0x8b, modRM, body[pos+3]}) {
			t.Errorf("missing Win64 save/restore of %s in %x", reg, body)
		}
	}
}

func phase4BlockBody(t *testing.T, img *JossBackendImageResult, label string) []byte {
	t.Helper()
	start, ok := img.TextSymbols[label]
	if !ok {
		t.Fatalf("missing %s in %v", label, img.TextSymbols)
	}
	body := img.Text[start:]
	for _, offset := range img.TextSymbols {
		if offset > start && offset-start < uint32(len(body)) {
			body = body[:offset-start]
		}
	}
	return body
}

func TestPhase4_LoopArgumentDisplacesColdValue(t *testing.T) {
	p := ir.NewProgram("loop_pressure")
	leaf := ir.NewFunction("identity", ir.TypeI64)
	p.AddFunction(leaf)
	arg := leaf.AddParam("x", ir.TypeI64)
	leaf.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: arg})
	fn := ir.NewFunction("main", ir.TypeI64)
	p.AddFunction(fn)
	entry := fn.EntryBlock
	loop, exit := fn.NewBlock("loop"), fn.NewBlock("exit")
	c := func(n int64) ir.Value { return ir.NewConstInt(n, ir.TypeI64) }
	slot := fn.NewTemp(ir.PtrType(ir.TypeI64), "counter")
	entry.AddInstruction(&ir.AllocaInst{Dest: slot, AllocType: ir.TypeI64})
	entry.AddInstruction(&ir.StoreInst{Ptr: slot, Val: c(0)})
	// Fill every nonvolatile register before introducing the loop argument.
	// The cold values have two static uses each, both after the loop.
	var cold []ir.Value
	for i := int64(0); i < 10; i++ {
		v := fn.NewTemp(ir.TypeI64, "cold")
		entry.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: v, Left: c(i), Right: c(1)})
		cold = append(cold, v)
	}
	step := fn.NewTemp(ir.TypeI64, "step")
	entry.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: step, Left: c(1), Right: c(2)})
	entry.SetTerminator(&ir.JumpTerminator{Target: loop})
	loop.Predecessors = []*ir.BasicBlock{entry, loop}
	inc, prev, next := fn.NewTemp(ir.TypeI64, "inc"), fn.NewTemp(ir.TypeI64, "prev"), fn.NewTemp(ir.TypeI64, "next")
	loop.AddInstruction(&ir.CallInst{Dest: inc, Callee: "identity", Args: []ir.Value{step}})
	loop.AddInstruction(&ir.LoadInst{Dest: prev, Ptr: slot})
	loop.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: next, Left: prev, Right: inc})
	loop.AddInstruction(&ir.StoreInst{Ptr: slot, Val: next})
	again := fn.NewTemp(ir.TypeBool, "again")
	loop.AddInstruction(&ir.CompareInst{Op: ir.OpCmpLt, Dest: again, Left: next, Right: c(12)})
	loop.SetTerminator(&ir.BranchTerminator{Cond: again, TrueBlock: loop, FalseBlock: exit})
	exit.Predecessors = []*ir.BasicBlock{loop}
	sum := next
	for _, v := range cold {
		for j := 0; j < 2; j++ {
			s := fn.NewTemp(ir.TypeI64, "sum")
			exit.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: s, Left: sum, Right: v})
			sum = s
		}
	}
	exit.SetTerminator(&ir.ReturnTerminator{Val: sum})
	if err := ir.NewVerifier().Verify(p); err != nil {
		t.Fatal(err)
	}
	exe, err := SelectCodeEmitter(HostTarget(), true).CompileInMemory(p)
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Free()
	if code, err := exe.Execute(); err != nil || code != 122 {
		t.Fatalf("loop pressure got %d (%v), want 122", code, err)
	}
	img, err := NewJossNativeBackend(Target{OS: "linux", Arch: "amd64"}, false).compileViaWire(p, "aot")
	if err != nil {
		t.Fatal(err)
	}
	body := phase4BlockBody(t, img, "fn_main::"+loop.Label)
	// A spill reloads the sole call argument into RDI from [rbp+disp8].
	if bytes.HasPrefix(body, []byte{0x48, 0x8b, 0x7d}) {
		t.Errorf("loop argument still loaded from the frame: %x", body)
	}
}

func TestPhase4_RegisterPressureNestedCallsAndPermutations(t *testing.T) {
	// Test parameter permutation and ten results from successive calls.
	p := ir.NewProgram("regpress")
	perm := ir.NewFunction("perm", ir.TypeI64)
	p.AddFunction(perm)
	p0 := perm.AddParam("a", ir.TypeI64)
	p1 := perm.AddParam("b", ir.TypeI64)
	p2 := perm.AddParam("c", ir.TypeI64)
	p3 := perm.AddParam("d", ir.TypeI64)
	p4 := perm.AddParam("e", ir.TypeI64)
	p5 := perm.AddParam("f", ir.TypeI64)
	p6 := perm.AddParam("g", ir.TypeI64)
	p7 := perm.AddParam("h", ir.TypeI64)
	t1 := perm.NewTemp(ir.TypeI64, "t1")
	t2 := perm.NewTemp(ir.TypeI64, "t2")
	t3 := perm.NewTemp(ir.TypeI64, "t3")
	t4 := perm.NewTemp(ir.TypeI64, "t4")
	perm.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: t1, Left: p0, Right: p7})
	perm.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpSub, Dest: t2, Left: p1, Right: p6})
	perm.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: t3, Left: p2, Right: p5})
	perm.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpSub, Dest: t4, Left: p3, Right: p4})
	s1 := perm.NewTemp(ir.TypeI64, "s1")
	s2 := perm.NewTemp(ir.TypeI64, "s2")
	s3 := perm.NewTemp(ir.TypeI64, "s3")
	s4 := perm.NewTemp(ir.TypeI64, "s4")
	perm.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpMul, Dest: s1, Left: t1, Right: ir.NewConstInt(3, ir.TypeI64)})
	perm.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: s2, Left: s1, Right: t2})
	perm.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: s3, Left: s2, Right: t3})
	perm.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: s4, Left: s3, Right: t4})
	perm.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: s4})

	leaf := ir.NewFunction("leaf", ir.TypeI64)
	p.AddFunction(leaf)
	lv := leaf.AddParam("v", ir.TypeI64)
	lr := leaf.NewTemp(ir.TypeI64, "lr")
	leaf.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: lr, Left: lv, Right: ir.NewConstInt(7, ir.TypeI64)})
	leaf.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: lr})

	mainFn := ir.NewFunction("main", ir.TypeI64)
	p.AddFunction(mainFn)
	var vals []ir.Value
	for i := 0; i < 10; i++ {
		v := mainFn.NewTemp(ir.TypeI64, "v")
		mainFn.EntryBlock.AddInstruction(&ir.CallInst{Dest: v, Callee: "leaf", Args: []ir.Value{ir.NewConstInt(int64(i), ir.TypeI64)}})
		vals = append(vals, v)
	}
	res := mainFn.NewTemp(ir.TypeI64, "res")
	// perm(7, 8, 9, 10, 11, 12, 13, 14) = 3*(7+14) + (8-13) + (9+12) + (10-11) = 63 - 5 + 21 - 1 = 78
	mainFn.EntryBlock.AddInstruction(&ir.CallInst{Dest: res, Callee: "perm", Args: vals[:8]})
	// Use v8 and v9 AFTER nested call to force live-across-call under pressure.
	acc := mainFn.NewTemp(ir.TypeI64, "acc")
	mainFn.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: acc, Left: res, Right: vals[8]})
	acc2 := mainFn.NewTemp(ir.TypeI64, "acc2")
	mainFn.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: acc2, Left: acc, Right: vals[9]})
	mainFn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: acc2})

	exe, err := SelectCodeEmitter(HostTarget(), true).CompileInMemory(p)
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Free()
	// 78 + (8+7) + (9+7) = 78 + 15 + 16 = 109
	if code, err := exe.Execute(); err != nil || code != 109 {
		t.Fatalf("regpress got %d (%v), want 109", code, err)
	}
}

func TestPhase4_BulkCopyOverlapZeroAndSpinlockHints(t *testing.T) {
	// Verify machine code hints and bulk ops on both architectures.
	p := ir.NewProgram("bulk")
	fn := ir.NewFunction("main", ir.TypeI64)
	p.AddFunction(fn)
	buf := fn.NewTemp(ir.TypeI64, "buf")
	fn.EntryBlock.AddInstruction(&ir.ExternCallInst{Dest: buf, Symbol: "joss_raw_map", Args: []ir.Value{ir.NewConstInt(4096, ir.TypeI64)}, RetType: ir.TypeI64, ArgTypes: []ir.Type{ir.TypeI64}})
	fn.EntryBlock.AddInstruction(&ir.ExternCallInst{Symbol: "joss_raw_zero", Args: []ir.Value{buf, ir.NewConstInt(256, ir.TypeI64)}, RetType: ir.TypeVoid, ArgTypes: []ir.Type{ir.TypeI64, ir.TypeI64}})
	fn.EntryBlock.AddInstruction(&ir.ExternCallInst{Symbol: "joss_raw_copy", Args: []ir.Value{buf, buf, ir.NewConstInt(64, ir.TypeI64)}, RetType: ir.TypeVoid, ArgTypes: []ir.Type{ir.TypeI64, ir.TypeI64, ir.TypeI64}})
	fn.EntryBlock.AddInstruction(&ir.ExternCallInst{Symbol: "joss_sched_event_lock", RetType: ir.TypeVoid})
	fn.EntryBlock.AddInstruction(&ir.ExternCallInst{Symbol: "joss_sched_event_unlock", RetType: ir.TypeVoid})
	fn.EntryBlock.AddInstruction(&ir.ExternCallInst{Symbol: "joss_raw_unmap", Args: []ir.Value{buf, ir.NewConstInt(4096, ir.TypeI64)}, RetType: ir.TypeVoid, ArgTypes: []ir.Type{ir.TypeI64, ir.TypeI64}})
	fn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})

	for _, arch := range []string{"amd64", "arm64"} {
		img, err := NewJossNativeBackend(Target{OS: "linux", Arch: arch}, false).CompileJITWireImage(p)
		if err != nil {
			t.Fatalf("%s: %v", arch, err)
		}
		if arch == "amd64" {
			if !bytes.Contains(img.Text, []byte{0xf3, 0x90}) {
				t.Errorf("amd64 spinlock missing pause (f3 90)")
			}
			if !bytes.Contains(img.Text, []byte{0xf3, 0x48, 0xab}) {
				t.Errorf("amd64 raw_zero missing rep stosq (f3 48 ab)")
			}
			if !bytes.Contains(img.Text, []byte{0xf3, 0x48, 0xa5}) {
				t.Errorf("amd64 raw_copy missing rep movsq (f3 48 a5)")
			}
			if !bytes.Contains(img.Text, []byte{0xfd}) || !bytes.Contains(img.Text, []byte{0xfc}) {
				t.Errorf("amd64 raw_copy missing std/cld for overlap copy")
			}
		} else {
			if !bytes.Contains(img.Text, []byte{0x3f, 0x20, 0x03, 0xd5}) {
				t.Errorf("arm64 spinlock missing yield (d503203f)")
			}
		}
	}

	// Execute real overlap copy & zero checks in JIT.
	execP := ir.NewProgram("bulk_exec")
	mainFn := ir.NewFunction("main", ir.TypeI64)
	execP.AddFunction(mainFn)
	base := mainFn.NewTemp(ir.TypeI64, "base")
	mainFn.EntryBlock.AddInstruction(&ir.ExternCallInst{Dest: base, Symbol: "joss_raw_map", Args: []ir.Value{ir.NewConstInt(4096, ir.TypeI64)}, RetType: ir.TypeI64, ArgTypes: []ir.Type{ir.TypeI64}})
	mainFn.EntryBlock.AddInstruction(&ir.ExternCallInst{Symbol: "joss_raw_zero", Args: []ir.Value{base, ir.NewConstInt(4096, ir.TypeI64)}, RetType: ir.TypeVoid, ArgTypes: []ir.Type{ir.TypeI64, ir.TypeI64}})

	setByte := func(blk *ir.BasicBlock, off, val ir.Value) {
		addr := mainFn.NewTemp(ir.TypeI64, "addr")
		ptr := mainFn.NewTemp(ir.PtrType(ir.TypeI64), "ptr")
		old := mainFn.NewTemp(ir.TypeI64, "old")
		clr := mainFn.NewTemp(ir.TypeI64, "clr")
		nw := mainFn.NewTemp(ir.TypeI64, "nw")
		blk.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: addr, Left: base, Right: off})
		blk.AddInstruction(&ir.CastInst{Dest: ptr, Val: addr, TargetType: ir.PtrType(ir.TypeI64)})
		blk.AddInstruction(&ir.LoadInst{Dest: old, Ptr: ptr})
		blk.AddInstruction(&ir.BinaryInst{Op: ir.OpAnd, Dest: clr, Left: old, Right: ir.NewConstInt(-256, ir.TypeI64)})
		blk.AddInstruction(&ir.BinaryInst{Op: ir.OpOr, Dest: nw, Left: clr, Right: val})
		blk.AddInstruction(&ir.StoreInst{Ptr: ptr, Val: nw})
	}
	getByte := func(blk *ir.BasicBlock, off ir.Value) ir.Value {
		addr := mainFn.NewTemp(ir.TypeI64, "addr")
		blk.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: addr, Left: base, Right: off})
		out := mainFn.NewTemp(ir.TypeI64, "b")
		blk.AddInstruction(&ir.ExternCallInst{Dest: out, Symbol: "joss_raw_byte", Args: []ir.Value{addr}, RetType: ir.TypeI64, ArgTypes: []ir.Type{ir.TypeI64}})
		return out
	}

	cur := mainFn.EntryBlock
	codeIdx := int64(1)
	for _, length := range []int64{0, 1, 7, 8, 9, 15, 16, 17, 65} {
		for _, delta := range []int64{0, 1, 7, 8, 17, -1, -7, -8, -17} {
			srcOff := int64(128)
			dstOff := srcOff + delta
			zPtr := mainFn.NewTemp(ir.TypeI64, "zptr")
			cur.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: zPtr, Left: base, Right: ir.NewConstInt(64, ir.TypeI64)})
			cur.AddInstruction(&ir.ExternCallInst{Symbol: "joss_raw_zero", Args: []ir.Value{zPtr, ir.NewConstInt(256, ir.TypeI64)}, RetType: ir.TypeVoid, ArgTypes: []ir.Type{ir.TypeI64, ir.TypeI64}})
			for i := int64(0); i < length; i++ {
				setByte(cur, ir.NewConstInt(srcOff+i, ir.TypeI64), ir.NewConstInt(((i*7+3)&0xff), ir.TypeI64))
			}
			sPtr := mainFn.NewTemp(ir.TypeI64, "sptr")
			dPtr := mainFn.NewTemp(ir.TypeI64, "dptr")
			cur.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: sPtr, Left: base, Right: ir.NewConstInt(srcOff, ir.TypeI64)})
			cur.AddInstruction(&ir.BinaryInst{Op: ir.OpAdd, Dest: dPtr, Left: base, Right: ir.NewConstInt(dstOff, ir.TypeI64)})
			cur.AddInstruction(&ir.ExternCallInst{Symbol: "joss_raw_copy", Args: []ir.Value{dPtr, sPtr, ir.NewConstInt(length, ir.TypeI64)}, RetType: ir.TypeVoid, ArgTypes: []ir.Type{ir.TypeI64, ir.TypeI64, ir.TypeI64}})
			for i := int64(0); i < length; i++ {
				got := getByte(cur, ir.NewConstInt(dstOff+i, ir.TypeI64))
				want := (i*7 + 3) & 0xff
				eq := mainFn.NewTemp(ir.TypeBool, "eq")
				cur.AddInstruction(&ir.CompareInst{Dest: eq, Op: ir.OpCmpEq, Left: got, Right: ir.NewConstInt(want, ir.TypeI64)})
				next := mainFn.NewBlock("ok")
				bad := mainFn.NewBlock("bad")
				next.Predecessors = []*ir.BasicBlock{cur}
				bad.Predecessors = []*ir.BasicBlock{cur}
				cur.SetTerminator(&ir.BranchTerminator{Cond: eq, TrueBlock: next, FalseBlock: bad})
				bad.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(codeIdx, ir.TypeI64)})
				cur = next
			}
			codeIdx++
		}
	}
	cur.AddInstruction(&ir.ExternCallInst{Symbol: "joss_raw_unmap", Args: []ir.Value{base, ir.NewConstInt(4096, ir.TypeI64)}, RetType: ir.TypeVoid, ArgTypes: []ir.Type{ir.TypeI64, ir.TypeI64}})
	cur.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})

	exe, err := SelectCodeEmitter(HostTarget(), true).CompileInMemory(execP)
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Free()
	if code, err := exe.Execute(); err != nil || code != 0 {
		t.Fatalf("bulk copy overlap failed at case %d: err=%v", code, err)
	}
}
