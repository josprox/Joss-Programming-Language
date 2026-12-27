package native

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/jossecurity/joss/pkg/ir"
)

func TestAAPCS64ExternClassifiesRegistersAndSpillsOverflowArgs(t *testing.T) {
	for _, target := range []Target{{OS: "linux", Arch: "arm64"}, {OS: "windows", Arch: "arm64"}, {OS: "darwin", Arch: "arm64"}} {
		program := ir.NewProgram("aapcs64_ffi_args")
		main := ir.NewFunction("main", ir.TypeF64)
		result := main.NewTemp(ir.TypeF64, "result")
		args := make([]ir.Value, 0, 18)
		for index := 0; index < 9; index++ {
			args = append(args, ir.NewConstFloat(float64(index)+0.5, ir.TypeF64))
		}
		for index := 0; index < 9; index++ {
			args = append(args, ir.NewConstInt(int64(200+index), ir.TypeI64))
		}
		main.EntryBlock.AddInstruction(&ir.ExternCallInst{
			Dest: result, Symbol: "joss_test_aapcs_args", LibraryPath: "joss_test",
			CallingConv: "c", Args: args, RetType: ir.TypeF64,
		})
		main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: result})
		program.AddFunction(main)

		code, _, err := SelectCodeEmitter(target, false).Compile(program)
		if err != nil {
			t.Fatalf("compile %s extern: %v", target, err)
		}
		// The Joss listing names symbols. Check the instructions themselves
		// in execution order, including all eight independent vector slots.
		words := []uint32{0xd10043ff} // sub sp, sp, #16
		for d := uint32(0); d < 8; d++ {
			words = append(words, 0x9e670200|d) // fmov dN, x16
		}
		words = append(words,
			0xf90003f0, 0xf90007f0, // str x16, [sp] and [sp, #8]
			0xd63f0200, // blr x16
			0x910043ff, // add sp, sp, #16
			0x9e660000, // fmov x0, d0
		)
		for _, word := range words {
			offset := bytes.Index(code, binary.LittleEndian.AppendUint32(nil, word))
			if offset < 0 || offset%4 != 0 {
				t.Fatalf("%s missing ordered AAPCS64 instruction %#08x", target, word)
			}
			code = code[offset+4:]
		}
	}
}
