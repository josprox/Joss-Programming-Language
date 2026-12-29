package native

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/jossecurity/joss/pkg/ir"
)

// Inspect the shared selector on both instruction sets, even on a host
// that can execute only one. A neighboring divisor exercises the fallback.
func TestPowerOfTwoRemainderSelection(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		for _, divisor := range []int64{4096, 4097} {
			p := ir.NewProgram("remainder")
			fn := ir.NewFunction("main", ir.TypeI64)
			p.AddFunction(fn)
			result := fn.NewTemp(ir.TypeI64, "result")
			fn.EntryBlock.AddInstruction(&ir.BinaryInst{Op: ir.OpMod, Dest: result, Left: ir.NewConstInt(-8193, ir.TypeI64), Right: ir.NewConstInt(divisor, ir.TypeI64)})
			fn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: result})
			image, err := NewJossNativeBackend(Target{OS: "linux", Arch: arch}, false).CompileJITWireImage(p)
			if err != nil {
				t.Fatal(err)
			}
			hasDivision := bytes.Contains(image.Text, []byte{0x49, 0xf7, 0xfb}) // idiv r11
			if arch == "arm64" {
				hasDivision = false
				for pos := 0; pos+4 <= len(image.Text); pos += 4 {
					if binary.LittleEndian.Uint32(image.Text[pos:])&0xffe0fc00 == 0x9ac00c00 { // sdiv Xd, Xn, Xm
						hasDivision = true
						break
					}
				}
			}
			if hasDivision != (divisor == 4097) {
				t.Errorf("%s divisor %d: division present = %v", arch, divisor, hasDivision)
			}
		}
	}
}

func TestArithmeticPlansJIT(t *testing.T) {
	for _, tc := range []struct {
		op   ir.Opcode
		x, y int64
		want int
	}{
		{ir.OpAdd, 3, 1, 4}, {ir.OpSub, 3, -1, 4}, {ir.OpMul, -3, 129, -387}, {ir.OpDiv, -11, 3, -3}, {ir.OpMod, -11, 3, -2}, {ir.OpMod, -1 << 63, -1, 0}, {ir.OpDiv, -11, -1, 11},
		{ir.OpAnd, 11, 6, 2}, {ir.OpOr, 11, 6, 15}, {ir.OpXor, 11, 6, 13}, {ir.OpShl, 3, 65, 6}, {ir.OpShr, -9, 65, -5},
		{ir.OpAdd, -1 << 32, 1 << 32, 0}, {ir.OpShr, -9, -1, -1},
		{ir.OpMod, -1 << 63, 4096, 0}, {ir.OpMod, -4097, 4096, -1},
		{ir.OpMod, -4095, 4096, -4095}, {ir.OpMod, 4097, 4096, 1},
		{ir.OpMod, 1<<62 + 1, 1 << 62, 1}, {ir.OpMod, -37, 1, 0},
	} {
		p := ir.NewProgram("arithmetic")
		f := ir.NewFunction("main", ir.TypeI64)
		p.AddFunction(f)
		result := f.NewTemp(ir.TypeI64, "result")
		f.EntryBlock.AddInstruction(&ir.BinaryInst{Dest: result, Op: tc.op, Left: ir.NewConstInt(tc.x, ir.TypeI64), Right: ir.NewConstInt(tc.y, ir.TypeI64)})
		f.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: result})
		if err := ir.NewVerifier().Verify(p); err != nil {
			t.Fatal(err)
		}
		exe, err := SelectCodeEmitter(HostTarget(), false).CompileInMemory(p)
		if err != nil {
			t.Fatal(err)
		}
		got, err := exe.Execute()
		exe.Free()
		if err != nil || got != tc.want {
			t.Errorf("%v: %d %v", tc, got, err)
		}
	}
}
