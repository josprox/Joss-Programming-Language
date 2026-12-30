package native

import (
	"testing"

	"github.com/jossecurity/joss/pkg/ir"
)

// The selector may forward only an immediately adjacent store/load pair. The
// observable value must remain correct whether the pair is eligible or not.
func TestSelectorSlotForwardingAdjacentAndSeparated(t *testing.T) {
	for _, tc := range []struct {
		name   string
		insert func(*ir.Function, *ir.TempValue)
	}{
		{
			name: "adjacent",
			insert: func(fn *ir.Function, slot *ir.TempValue) {
				fn.EntryBlock.AddInstruction(&ir.StoreInst{Ptr: slot, Val: ir.NewConstInt(41, ir.TypeI64)})
			},
		},
		{
			name: "separated_by_move",
			insert: func(fn *ir.Function, slot *ir.TempValue) {
				fn.EntryBlock.AddInstruction(&ir.StoreInst{Ptr: slot, Val: ir.NewConstInt(41, ir.TypeI64)})
				moved := fn.NewTemp(ir.TypeI64, "intervening")
				fn.EntryBlock.AddInstruction(&ir.MoveInst{Dest: moved, Src: ir.NewConstInt(7, ir.TypeI64)})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			program := ir.NewProgram("slot_forwarding_" + tc.name)
			main := ir.NewFunction("main", ir.TypeI64)
			program.AddFunction(main)
			slot := main.NewTemp(ir.PtrType(ir.TypeI64), "slot")
			main.EntryBlock.AddInstruction(&ir.AllocaInst{Dest: slot, AllocType: ir.TypeI64})
			tc.insert(main, slot)
			loaded := main.NewTemp(ir.TypeI64, "loaded")
			main.EntryBlock.AddInstruction(&ir.LoadInst{Dest: loaded, Ptr: slot})
			main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: loaded})
			if err := ir.NewVerifier().Verify(program); err != nil {
				t.Fatal(err)
			}
			executable, err := SelectCodeEmitter(HostTarget(), false).CompileInMemory(program)
			if err != nil {
				t.Fatal(err)
			}
			defer executable.Free()
			got, err := executable.Execute()
			if err != nil || got != 41 {
				t.Fatalf("got %d (%v), want 41", got, err)
			}
		})
	}
}

// Equal-cost live ranges must remain executable when the allocator chooses
// the interval ending farthest away as the eviction candidate. Keep enough
// values live to force the linear scan through both caller and callee pools.
func TestLinearScanEqualCostFarEndParity(t *testing.T) {
	program := ir.NewProgram("equal_cost_ranges")
	main := ir.NewFunction("main", ir.TypeI64)
	program.AddFunction(main)
	values := make([]*ir.TempValue, 0, 14)
	for i := 0; i < 14; i++ {
		value := main.NewTemp(ir.TypeI64, "value")
		main.EntryBlock.AddInstruction(&ir.MoveInst{Dest: value, Src: ir.NewConstInt(int64(i+1), ir.TypeI64)})
		values = append(values, value)
	}
	sum := values[0]
	for _, value := range values[1:] {
		next := main.NewTemp(ir.TypeI64, "sum")
		main.EntryBlock.AddInstruction(&ir.BinaryInst{Dest: next, Op: ir.OpAdd, Left: sum, Right: value})
		sum = next
	}
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: sum})
	if err := ir.NewVerifier().Verify(program); err != nil {
		t.Fatal(err)
	}
	executable, err := SelectCodeEmitter(HostTarget(), false).CompileInMemory(program)
	if err != nil {
		t.Fatal(err)
	}
	defer executable.Free()
	got, err := executable.Execute()
	if err != nil || got != 105 {
		t.Fatalf("got %d (%v), want 105", got, err)
	}
}
