package ir

import "testing"

func TestLoopGCSafepoint(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		user, owner, allocate, want bool
	}{
		{"numeric", true, true, false, false},
		{"application", true, true, true, true},
		{"collector", false, true, true, false},
		{"missing owner", true, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := NewFunction("test", TypeVoid)
			header := fn.NewBlock("cond")
			body := fn.NewBlock("body")
			marker := &BinaryInst{Dest: fn.NewTemp(TypeI64, "sum"), Op: OpAdd}
			header.AddInstruction(marker)
			if tc.allocate {
				inner := &BasicBlock{Instructions: []Instruction{&CallInst{Callee: "churn"}}}
				body.AddInstruction(&TryCatchInst{CatchBlocks: []*BasicBlock{inner}})
			}
			l := Lowerer{currentFn: fn, currentUnitPath: "main.joss", hasLoopGC: tc.owner}
			if !tc.user {
				l.currentUnitPath = "<std/mem/gc.joss>"
			}
			l.prog = NewProgram("poll")
			exit := fn.NewBlock("exit")
			l.recordLoopGC(header, exit, 0)
			exit.AddInstruction(&CallInst{Callee: "unrelated"})
			l.insertLoopGCPolls()
			if !tc.want {
				if len(header.Instructions) != 1 || header.Instructions[0] != marker {
					t.Fatal("unexpected poll")
				}
				return
			}
			call, ok := header.Instructions[0].(*CallInst)
			if !ok || call.Callee != "__joss_memory_loop_poll" || len(header.Instructions) != 2 || header.Instructions[1] != marker {
				t.Fatalf("unexpected condition: %v", header.Instructions)
			}
		})
	}
}

func TestLoopGCDirectCalls(t *testing.T) {
	for _, tc := range []struct {
		name string
		leaf Instruction
		want bool
	}{
		{"arithmetic", &BinaryInst{Dest: NewFunction("add", TypeI64).NewTemp(TypeI64, "sum"), Op: OpAdd}, false},
		{"allocates", &NewArrayInst{}, true},
		{"recursive", &CallInst{Callee: "wrapper"}, true},
		{"unresolved", &CallInst{Callee: "unknown"}, true},
		{"indirect", &CallIndirectInst{}, true},
		{"boxes", &BoxValueInst{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := NewFunction("main", TypeVoid)
			l := Lowerer{currentFn: main, prog: NewProgram("test"), hasLoopGC: true, currentUnitPath: "main.joss"}
			header := main.NewBlock("cond")
			exit := main.NewBlock("exit")
			body := main.NewBlock("body")
			body.AddInstruction(&CallInst{Callee: "wrapper"})
			l.recordLoopGC(header, exit, 1)
			// Lowering a later catch can reuse this slice. The saved block must survive.
			main.Blocks[3] = exit
			wrapper := NewFunction("wrapper", TypeI64)
			wrapper.EntryBlock.AddInstruction(&CallInst{Callee: "leaf"})
			leaf := NewFunction("leaf", TypeI64)
			leaf.EntryBlock.AddInstruction(tc.leaf)
			l.prog.AddFunction(wrapper)
			l.prog.AddFunction(leaf)
			l.insertLoopGCPolls()
			if got := len(header.Instructions) != 0; got != tc.want {
				t.Fatalf("poll = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLoopGCArrayAccesses(t *testing.T) {
	fn := NewFunction("arr_loop", TypeVoid)
	arrI64 := fn.AddParam("a", ArrayType(TypeI64))
	arrMixed := fn.AddParam("m", ArrayType(TypeMixed))
	idxI64 := fn.AddParam("i", TypeI64)
	idxMixed := fn.AddParam("mi", TypeMixed)
	valI64 := fn.AddParam("v", TypeI64)
	valMixed := fn.AddParam("mv", TypeMixed)

	for _, tc := range []struct {
		name         string
		optLevel     int
		inst         Instruction
		wantPoll     bool
		wantSlowFlag bool
	}{
		{"array_get_i64_exempt", 1, &ArrayGetInst{Dest: fn.NewTemp(TypeI64, "g1"), Array: arrI64, Index: idxI64}, false, false},
		{"array_get_mixed_exempt", 1, &ArrayGetInst{Dest: fn.NewTemp(TypeMixed, "g2"), Array: arrMixed, Index: idxMixed}, false, false},
		{"array_get_opt0_exempt", 0, &ArrayGetInst{Dest: fn.NewTemp(TypeI64, "g3"), Array: arrI64, Index: idxI64}, false, false},
		{"array_set_i64_opt1_defers_to_slow_path", 1, &ArraySetInst{Array: arrI64, Index: idxI64, Val: valI64}, false, true},
		{"array_set_i64_opt0_keeps_poll", 0, &ArraySetInst{Array: arrI64, Index: idxI64, Val: valI64}, true, false},
		{"array_set_mixed_array_keeps_poll", 1, &ArraySetInst{Array: arrMixed, Index: idxI64, Val: valI64}, true, false},
		{"array_set_mixed_index_keeps_poll", 1, &ArraySetInst{Array: arrI64, Index: idxMixed, Val: valI64}, true, false},
		{"array_set_mixed_val_keeps_poll", 1, &ArraySetInst{Array: arrI64, Index: idxI64, Val: valMixed}, true, false},
		{"new_array_keeps_poll", 1, &NewArrayInst{Dest: fn.NewTemp(ArrayType(TypeI64), "na"), ElemType: TypeI64}, true, false},
		{"map_set_keeps_poll", 1, &MapSetInst{Map: arrMixed, Key: idxMixed, Val: valMixed}, true, false},
		{"new_object_keeps_poll", 1, &NewObjectInst{Dest: fn.NewTemp(PtrType(StructType("Foo", nil)), "o"), ClassName: "Foo"}, true, false},
		{"array_push_builtin_keeps_poll", 1, &CallBuiltinInst{BuiltinID: "array_push", Args: []Value{arrI64, valI64}}, true, false},
		{"string_concat_keeps_poll", 1, &BinaryInst{Dest: fn.NewTemp(TypeString, "s"), Op: OpAdd, Left: NewConstString("a"), Right: NewConstString("b")}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := NewFunction("test", TypeVoid)
			header := f.NewBlock("cond")
			body := f.NewBlock("body")
			exit := f.NewBlock("exit")
			body.AddInstruction(tc.inst)
			l := Lowerer{currentFn: f, prog: NewProgram("test"), hasLoopGC: true, currentUnitPath: "main.joss", OptLevel: tc.optLevel}
			l.recordLoopGC(header, exit, 0)
			l.insertLoopGCPolls()
			gotPoll := len(header.Instructions) != 0
			if gotPoll != tc.wantPoll {
				t.Fatalf("poll = %v, want %v", gotPoll, tc.wantPoll)
			}
			if l.needsSlowArrayGCPoll != tc.wantSlowFlag {
				t.Fatalf("needsSlowArrayGCPoll = %v, want %v", l.needsSlowArrayGCPoll, tc.wantSlowFlag)
			}
		})
	}
}
