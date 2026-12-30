package native

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/jossecurity/joss/pkg/ir"
)

// Inspect the compiled image without executing optional instructions on a
// machine that might lack them. Runtime vectors exercise the checked wrappers.
func TestCryptoDeclarativeISA(t *testing.T) {
	p := ir.NewProgram("crypto_vectors")
	fn := ir.NewFunction("main", ir.TypeI64)
	p.AddFunction(fn)
	features := fn.NewTemp(ir.TypeI64, "features")
	fn.EntryBlock.AddInstruction(&ir.ExternCallInst{Dest: features, Symbol: "joss_crypto_cpuid", RetType: ir.TypeI64})
	for _, name := range []string{"joss_crypto_aes128", "joss_crypto_aes256", "joss_crypto_clmul64"} {
		call := &ir.ExternCallInst{Symbol: name, RetType: ir.TypeVoid}
		n := 2
		if name == "joss_crypto_clmul64" {
			n = 3
		}
		for i := 0; i < n; i++ {
			call.Args = append(call.Args, ir.NewConstInt(int64(i+1), ir.TypeI64))
			call.ArgTypes = append(call.ArgTypes, ir.TypeI64)
		}
		fn.EntryBlock.AddInstruction(call)
	}
	fn.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: features})
	if err := ir.NewVerifier().Verify(p); err != nil {
		t.Fatal(err)
	}
	for _, target := range []Target{
		{OS: "windows", Arch: "amd64"}, {OS: "linux", Arch: "amd64"},
		{OS: "windows", Arch: "arm64"}, {OS: "linux", Arch: "arm64"}, {OS: "darwin", Arch: "arm64"}, {OS: "android", Arch: "arm64"},
	} {
		t.Run(target.String(), func(t *testing.T) {
			image, err := NewJossNativeBackend(target, false).CompileJITWireImage(p)
			if err != nil {
				t.Fatal(err)
			}
			check := func(form, encoded string, want int) {
				t.Helper()
				vector, err := hex.DecodeString(encoded)
				if err != nil {
					t.Fatal(err)
				}
				if got := bytes.Count(image.Text, vector); got != want {
					t.Errorf("%s appeared %d times, want %d in %x", form, got, want, image.Text)
				}
			}
			if target.Arch == "amd64" {
				check("CPUID leaf 1 preserving RBX", "4989dab8010000000fa24c89d34889c8", 1)
				check("AESENC", "660f38dcc1", 9+13)
				check("AESENCLAST", "660f38ddc1", 2)
				check("PCLMULQDQ low lanes", "660f3a44c100", 1)
			} else {
				check("AESE", "2048284e", 10+14)
				check("AESMC", "0068284e", 9+13)
				check("EOR final key", "001c216e", 2)
				check("PMULL low lanes", "00e0e10e", 1)
				check("store product", "0000803d", 1)
			}
		})
	}
}
