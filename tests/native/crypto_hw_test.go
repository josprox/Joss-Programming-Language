package native_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/cpu"
)

// Keep the forced portable engine as a second oracle alongside the Go and
// NIST vectors in TestDifferential_AES128. Exercise carry into the next
// counter byte, truncated final blocks and tag failures in both directions.
func TestDifferential_CryptoHardware(t *testing.T) {
	const fixture = `
JossCryptoHardware $hardware = new JossCryptoHardware()
print("AES=" . strval($hardware->hasAES() ? 1 : 0) . " CLMUL=" . strval($hardware->hasCLMUL() ? 1 : 0))
array<int> $nonce = [2, 34, 255, 0, 66, 128, 255, 36, 100, 3, 200, 248]
array<int> $aad = [211, 2, 100, 222, 44, 1, 3, 230, 8, 7, 7, 1, 0, 7, 3, 2, 180]
foreach ([16, 32] as $width) {
    array<int> $key = []
    while (count($key) < $width) {
        $key[] = 255 - count($key) * 7
    }
    JossAESGCM $auto = new JossAESGCM($key)
    JossAESGCM $portable = new JossAESGCM($key, true)
    guard (!$portable->acceleratedAES() && !$portable->acceleratedGHASH()) : { throw "portable override ignored" }
    guard ($auto->acceleratedAES() == $hardware->hasAES() && $auto->acceleratedGHASH() == $hardware->hasCLMUL()) : { throw "capability mismatch" }
    foreach ([0, 1, 15, 16, 17, 63, 64, 65, 257, 4097] as $length) {
        array<int> $plain = []
        while (count($plain) < $length) {
            $plain[] = __joss_bit_and(count($plain) * 13 + 197, 255)
        }
        $nonce[0] = __joss_bit_and($length, 255)
        $nonce[1] = $length >> 8
        array<int> $sealed = $auto->seal($nonce, $aad, $plain)
        array<int> $reference = $portable->seal($nonce, $aad, $plain)
        guard (count($sealed) == $length + 16 && count($sealed) == count($reference)) : { throw "length mismatch" }
        int $i = 0
        while ($i < count($sealed)) {
            guard ($sealed[$i] == $reference[$i]) : { throw "ciphertext or tag mismatch" }
            $i++
        }
        foreach ([$auto, $portable] as $engine) {
            array<int> $got = $engine->open($nonce, $aad, $sealed)
            guard (count($got) == $length) : { throw "unexpected plaintext length" }
            $i = 0
            while ($i < $length) {
                guard ($got[$i] == $plain[$i]) : { throw "plaintext mismatch" }
                $i++
            }
            $sealed[$length] = __joss_bit_xor($sealed[$length], 1)
            bool $rejected = false
            try {
                $engine->open($nonce, $aad, $sealed)
            } catch ($error) {
                $rejected = strval($error) == "AES-GCM authentication failed"
            }
            guard ($rejected) : { throw "accepted altered tag" }
            $sealed[$length] = __joss_bit_xor($sealed[$length], 1)
        }
    }
}
print("CRYPTO_PARITY_OK")
`
	dir := t.TempDir()
	path := filepath.Join(dir, "hardware.joss")
	if err := os.WriteFile(path, []byte(fixture), 0600); err != nil {
		t.Fatal(err)
	}
	bin, buildOut, err := wbBuildWithCLI(t, dir, path, "hardware", "native")
	if err != nil {
		t.Fatalf("build crypto parity: %v\n%s", err, buildOut)
	}
	aes, clmul := cpu.X86.HasAES, cpu.X86.HasPCLMULQDQ
	if runtime.GOARCH == "arm64" {
		aes, clmul = cpu.ARM64.HasAES, cpu.ARM64.HasPMULL
	}
	bit := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	want := fmt.Sprintf("AES=%d CLMUL=%d\nCRYPTO_PARITY_OK", bit(aes), bit(clmul))
	var jit []byte
	for _, cmd := range []*exec.Cmd{exec.Command(wbBuildJossCLI(t), "run", path), exec.Command(bin)} {
		cmd.Dir = dir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil || stderr.Len() != 0 || wbNormalizeOutput(stdout.String()) != want {
			t.Fatalf("%s: %v stdout=%q stderr=%q want=%q", cmd.Path, err, stdout.String(), stderr.String(), want)
		}
		if jit != nil && !bytes.Equal(jit, stdout.Bytes()) {
			t.Fatalf("JIT/AOT output differs: %q vs %q", jit, stdout.Bytes())
		}
		jit = stdout.Bytes()
	}
}
