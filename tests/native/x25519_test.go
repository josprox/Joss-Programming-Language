package native_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDifferential_X25519(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x25519.joss")
	const source = `
array<int> $key = [119, 7, 109, 10, 115, 24, 165, 125, 60, 22, 193, 114, 81, 178, 102, 69, 223, 76, 47, 135, 235, 192, 153, 42, 177, 119, 251, 165, 29, 185, 44, 42]
array<int> $peer = [222, 158, 219, 125, 123, 125, 193, 180, 211, 91, 97, 194, 236, 228, 53, 55, 63, 131, 67, 200, 91, 120, 103, 77, 173, 252, 126, 20, 111, 136, 43, 79]
array<int> $publicExpected = [133, 32, 240, 9, 137, 48, 167, 84, 116, 139, 125, 220, 180, 62, 247, 90, 13, 191, 58, 13, 38, 56, 26, 244, 235, 164, 169, 142, 170, 155, 78, 106]
array<int> $secretExpected = [74, 93, 157, 91, 164, 206, 45, 225, 114, 142, 59, 244, 128, 53, 15, 37, 224, 126, 33, 201, 71, 209, 158, 51, 118, 240, 155, 60, 30, 22, 23, 66]
array<int> $public = JossX25519::publicKey($key)
array<int> $secret = JossX25519::sharedSecret($key, $peer)
int $i = 0
while ($i < 32) {
    guard ($public[$i] == $publicExpected[$i] && $secret[$i] == $secretExpected[$i]) : {
        throw "RFC 7748 X25519 mismatch at byte " . strval($i)
    }
    $i++
}
array<int> $zero = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
bool $rejected = false
try {
    JossX25519::sharedSecret($key, $zero)
} catch ($error) {
    $rejected = strval($error) == "X25519 rejected an all-zero shared secret"
}
guard ($rejected) : {
    throw "X25519 accepted an all-zero shared secret"
}
$key[16] = 256
$rejected = false
try {
    JossX25519::publicKey($key)
} catch ($error) {
    $rejected = strval($error) == "X25519 key contains an invalid byte"
}
guard ($rejected) : {
    throw "X25519 accepted a non-byte"
}

`
	var cases strings.Builder
	cases.WriteString(source)
	arr := func(b []byte) string { return strings.ReplaceAll(fmt.Sprint(b), " ", ", ") }
	for i := 0; i < 16; i++ {
		a, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		peer := make([]byte, 32)
		switch {
		case i < 8:
			b, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			peer = b.PublicKey().Bytes()
		case i < 12:
			// Alternate maximal and zero radix-2^16 limbs at each byte offset.
			for j := range peer {
				if (i+j)%4 < 2 {
					peer[j] = 255
				}
			}
		default:
			if _, err := rand.Read(peer); err != nil {
				t.Fatal(err)
			}
		}
		b, err := ecdh.X25519().NewPublicKey(peer)
		if err != nil {
			t.Fatal(err)
		}
		shared, err := a.ECDH(b)
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 1 {
			peer[31] |= 128
		} // RFC 7748 masks the peer's high bit.
		fmt.Fprintf(&cases, `
$key = %s
$peer = %s
$publicExpected = %s
$secretExpected = %s
$public = JossX25519::publicKey($key)
$secret = JossX25519::sharedSecret($key, $peer)
$i = 0
while ($i < 32) {
    guard ($public[$i] == $publicExpected[$i] && $secret[$i] == $secretExpected[$i]) : {
        throw "crypto/ecdh X25519 mismatch case %d at byte " . strval($i)
    }
    $i++
}
`, arr(a.Bytes()), arr(peer), arr(a.PublicKey().Bytes()), arr(shared), i)
	}
	// Include both ends of scalar clamping and peer coordinates around p.
	for _, fill := range []byte{0, 255} {
		key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{fill}, 32))
		if err != nil {
			t.Fatal(err)
		}
		for _, low := range []byte{236, 237, 238, 239, 246, 255} {
			peer := bytes.Repeat([]byte{255}, 32)
			peer[0] = low
			pk, err := ecdh.X25519().NewPublicKey(peer)
			if err != nil {
				t.Fatal(err)
			}
			shared, err := key.ECDH(pk)
			fmt.Fprintf(&cases, "\n$key = %s\n$peer = %s\n", arr(key.Bytes()), arr(peer))
			if low <= 238 {
				if err == nil {
					t.Fatal("crypto/ecdh accepted low-order peer")
				}
				cases.WriteString(`
$rejected = false
try {
    JossX25519::sharedSecret($key, $peer)
} catch ($error) {
    $rejected = strval($error) == "X25519 rejected an all-zero shared secret"
}
guard ($rejected) : { throw "X25519 accepted low-order peer" }
`)
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&cases, `
$secretExpected = %s
$secret = JossX25519::sharedSecret($key, $peer)
$i = 0
while ($i < 32) {
    guard ($secret[$i] == $secretExpected[$i]) : {
        throw "X25519 boundary mismatch scalar %d peer %d at byte " . strval($i)
    }
    $i++
}
`, arr(shared), fill, low)
		}
	}
	cases.WriteString(`print("X25519_OK")`)
	if err := os.WriteFile(path, []byte(cases.String()), 0600); err != nil {
		t.Fatal(err)
	}
	bin, output, err := wbBuildWithCLI(t, dir, path, "x25519", "native")
	if err != nil {
		t.Fatalf("build X25519: %v\n%s", err, output)
	}
	run := exec.Command(wbBuildJossCLI(t), "run", path)
	run.Dir = dir
	got, err := run.CombinedOutput()
	if err != nil || wbNormalizeOutput(string(got)) != "X25519_OK" {
		t.Fatalf("JIT X25519: %v\n%s", err, got)
	}
	gotAOT, exit, err := wbRunBinary(t, bin, dir, nil)
	if err != nil || exit != 0 || gotAOT != "X25519_OK" {
		t.Fatalf("AOT X25519: exit %d (%v)\n%s", exit, err, gotAOT)
	}
}
