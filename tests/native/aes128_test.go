package native_test

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDifferential_AES128(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aes128.joss")
	const fixture = `
array<int> $key = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
array<int> $input = [0, 17, 34, 51, 68, 85, 102, 119, 136, 153, 170, 187, 204, 221, 238, 255]
array<int> $expected = [105, 196, 224, 216, 106, 123, 4, 48, 216, 205, 183, 128, 112, 180, 197, 90]
JossAES128 $aes = new JossAES128($key)
array<int> $got = $aes->encrypt($input)
int $i = 0
while ($i < 16) {
    guard ($expected[$i] == $got[$i]) : {
        throw "AES block mismatch at " . strval($i)
    }
    $i++
}
array<int> $nonce = [20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9]
array<int> $aad = [8, 9, 0, 1, 2]
array<int> $message = []
$i = 0
while ($i < 37) {
    $message[] = $i * 3
    $i++
}
JossAES128GCM $gcm = new JossAES128GCM($key)
array<int> $ciphertext = $gcm->seal($nonce, $aad, $message)
array<int> $expectedGCM = [%s]
array<int> $opened = $gcm->open($nonce, $aad, $ciphertext)
guard (count($ciphertext) == count($expectedGCM) && count($opened) == count($message)) : {
    throw "AES-GCM length mismatch"
}
$i = 0
while ($i < count($expectedGCM)) {
    guard ($expectedGCM[$i] == $ciphertext[$i]) : {
        throw "AES-GCM mismatch at " . strval($i)
    }
    $i++
}
$i = 0
while ($i < count($message)) {
    guard ($opened[$i] == $message[$i]) : {
        throw "AES-GCM plaintext mismatch"
    }
    $i++
}
$aad[0] = 7
bool $rejected = false
try {
    $gcm->open($nonce, $aad, $ciphertext)
} catch ($error) {
    $rejected = strval($error) == "AES-GCM authentication failed"
}
guard ($rejected) : {
    throw "AES-GCM accepted modified associated data"
}
array<int> $longKey = []
$i = 0
while ($i < 32) {
    $longKey[] = $i
    $i++
}
JossAESBlock $aes256 = new JossAESBlock($longKey)
array<int> $block256 = $aes256->encrypt($input)
array<int> $expected256 = [142, 162, 183, 202, 81, 103, 69, 191, 234, 252, 73, 144, 75, 73, 96, 137]
$i = 0
while ($i < 16) {
    guard ($block256[$i] == $expected256[$i]) : { throw "AES-256 block mismatch" }
    $i++
}
$aad[0] = 8
JossAESGCM $compact = new JossAESGCM($longKey)
array<int> $packedWire = [%s]
own<JossBuffer> $wire = new JossBuffer(count($packedWire) + 1)
$wire->appendByte(255)
$wire->appendBytes($packedWire)
string $payload = $compact->openBytes($nonce, $aad, $wire->toString(), 1)
array<int> $unpacked = __joss_view_bytes($payload)
guard (count($unpacked) == count($message)) : {
    throw "Packed AES-256-GCM length mismatch"
}
$i = 0
while ($i < count($message)) {
    guard ($unpacked[$i] == $message[$i]) : {
        throw "Packed AES-256-GCM plaintext mismatch"
    }
    $i++
}
$wire->set(1, __joss_bit_xor($wire->get(1), 1))
$rejected = false
try {
    $compact->openBytes($nonce, $aad, $wire->toString(), 1)
} catch ($error) {
    $rejected = strval($error) == "AES-GCM authentication failed"
}
guard ($rejected) : {
    throw "Packed AES-256-GCM accepted altered ciphertext"
}
print("AES128_OK")
`
	var key [16]byte
	for i := range key {
		key[i] = byte(i)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte{20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9}
	aad := []byte{8, 9, 0, 1, 2}
	var message [37]byte
	for i := range message {
		message[i] = byte(i * 3)
	}
	var expected []string
	for _, value := range gcm.Seal(nil, nonce, message[:], aad) {
		expected = append(expected, fmt.Sprint(value))
	}
	var longKey [32]byte
	for i := range longKey {
		longKey[i] = byte(i)
	}
	block256, err := aes.NewCipher(longKey[:])
	if err != nil {
		t.Fatal(err)
	}
	gcm256, err := cipher.NewGCM(block256)
	if err != nil {
		t.Fatal(err)
	}
	var wire []string
	for _, b := range gcm256.Seal(nil, nonce, message[:], aad) {
		wire = append(wire, fmt.Sprint(b))
	}
	source := fmt.Sprintf(fixture, strings.Join(expected, ", "), strings.Join(wire, ", "))
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	bin, output, err := wbBuildWithCLI(t, dir, path, "aes128", "native")
	if err != nil {
		t.Fatalf("build AES128: %v\n%s", err, output)
	}
	run := exec.Command(wbBuildJossCLI(t), "run", path)
	run.Dir = dir
	got, err := run.CombinedOutput()
	if err != nil || wbNormalizeOutput(string(got)) != "AES128_OK" {
		t.Fatalf("JIT AES128: %v\n%s", err, got)
	}
	gotAOT, exit, err := wbRunBinary(t, bin, dir, nil)
	if err != nil || exit != 0 || gotAOT != "AES128_OK" {
		t.Fatalf("AOT AES128: exit %d (%v)\n%s", exit, err, gotAOT)
	}
}
