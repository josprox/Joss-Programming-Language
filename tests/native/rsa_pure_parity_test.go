package native_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	backend "github.com/jossecurity/joss/pkg/backend/native"
)

func TestNativeRSARepeatedSigning(t *testing.T) {
	key := x509TestRSAKey(t, 2048)
	dir := t.TempDir()
	data := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(filepath.Join(dir, "private.pem"), data, 0600); err != nil {
		t.Fatal(err)
	}
	const source = `
string $key = file_get_contents("private.pem")
int $index = 0
int $start = __joss_cpu_micros()
while ($index < 32) {
    string $signature = rsa_sign_sha256("object-" . strval($index), $key)
    print($signature)
    $index++
}
int $end = __joss_cpu_micros()
guard (__joss_memory_check_integrity()) : { throw "RSA allocation integrity" }
print($end - $start)
`
	path := filepath.Join(dir, "rsa_batch.joss")
	if err := os.WriteFile(path, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	bin, log, err := wbBuildWithCLI(t, dir, path, "rsa_batch", "native")
	if err != nil {
		t.Fatalf("build RSA batch: %v\n%s", err, log)
	}
	for _, cmd := range []*exec.Cmd{exec.Command(wbBuildJossCLI(t), "run", path), exec.Command(bin)} {
		cmd.Dir = dir
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd, err, output)
		}
		lines := strings.Fields(string(output))
		if len(lines) != 33 {
			t.Fatalf("%s: expected 32 signatures and elapsed CPU, got %d fields", cmd, len(lines))
		}
		for i, line := range lines[:32] {
			sig, err := base64.StdEncoding.DecodeString(line)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte(fmt.Sprintf("object-%d", i)))
			if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
				t.Fatalf("signature %d: %v", i, err)
			}
		}
		us, err := strconv.ParseInt(lines[32], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if us > 0 {
			t.Logf("%s: RSA-2048 mean CPU %.3f ms over 32 verified signatures", filepath.Base(cmd.Path), float64(us)/32000)
		}
	}
}

func TestNativeRSAPublicReachability(t *testing.T) {
	program := lowerTestProgram(t, `print(JossRsaPublic::verifyPSSSHA256([1], [2], [3]))`, "rsa_public_only", backend.HostTarget(), true)
	for _, name := range []string{"__joss_rsa_public_65537", "__joss_bi_mont_mul_into", "__joss_bi_r2"} {
		if program.Functions[name] == nil {
			t.Fatalf("missing shared RSA operation %s", name)
		}
	}
	for _, name := range []string{"__joss_builtin_rsa_sign_sha256", "__joss_rsa_sign_sha256_pure", "__joss_rsa_pem_decode", "__joss_bi_modpow", "__joss_bi_crt_base"} {
		if program.Functions[name] != nil {
			t.Fatalf("public verification pulled in private RSA routine %s", name)
		}
	}
}

func TestNativeRSAPureParity(t *testing.T) {
	// 2050-bit RSA also covers CRT primes that do not occupy a whole
	// number of 64-bit limbs, exercising the generic reduction path.
	for _, bits := range []int{2048, 2050, 3072, 4096} {
		t.Run(fmt.Sprintf("RSA%d", bits), func(t *testing.T) {
			checkRSAPureParity(t, bits)
		})
	}
}

func checkRSAPureParity(t *testing.T, bits int) {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d key: %v", bits, err)
	}

	pkcs1DER := x509.MarshalPKCS1PrivateKey(key)
	pkcs1PEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: pkcs1DER,
	})

	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8 key: %v", err)
	}
	pkcs8PEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pkcs8DER,
	})

	const msg = "joss-pure-rsa-pkcs1v15-sha256-parity-test"
	digest := sha256.Sum256([]byte(msg))
	sigBytes, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("go SignPKCS1v15: %v", err)
	}
	expectedSig := base64.StdEncoding.EncodeToString(sigBytes)

	dir := t.TempDir()
	pkcs1Path := filepath.Join(dir, "key_pkcs1.pem")
	pkcs8Path := filepath.Join(dir, "key_pkcs8.pem")
	if err := os.WriteFile(pkcs1Path, pkcs1PEM, 0600); err != nil {
		t.Fatalf("write pkcs1 PEM: %v", err)
	}
	if err := os.WriteFile(pkcs8Path, pkcs8PEM, 0600); err != nil {
		t.Fatalf("write pkcs8 PEM: %v", err)
	}

	// Keep the CRT fields intact but give d an OCTET STRING tag. Even though
	// CRT signing does not need a copy of d, the DER reader must require INTEGER.
	var sequence asn1.RawValue
	if _, err := asn1.Unmarshal(pkcs1DER, &sequence); err != nil {
		t.Fatal(err)
	}
	remaining := sequence.Bytes
	for i := 0; i < 3; i++ {
		var field asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &field)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(remaining) == 0 || remaining[0] != asn1.TagInteger {
		t.Fatal("missing private exponent")
	}
	malformed := append([]byte(nil), pkcs1DER...)
	malformed[len(malformed)-len(remaining)] = asn1.TagOctetString
	badPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: malformed})
	if err := os.WriteFile(filepath.Join(dir, "bad_d.pem"), badPEM, 0600); err != nil {
		t.Fatal(err)
	}

	src := fmt.Sprintf(`
string $pem1 = file_get_contents("%s")
string $pem8 = file_get_contents("%s")
string $msg = "%s"
string $badKey = file_get_contents("bad_d.pem")
bool $badTagRejected = false
try {
    string $unexpected = rsa_sign_sha256($msg, $badKey)
    guard ($unexpected == "") : { throw "Unexpected signature" }
} catch ($tagError) {
    $badTagRejected = strval($tagError) == "Unexpected DER element tag"
}
guard ($badTagRejected) : { throw "RSA private exponent tag not validated" }
bool $badWidthRejected = false
try {
    __joss_rsa_public_65537([1], [3])
} catch ($err) {
    $badWidthRejected = strval($err) == "Invalid RSA public operation width or modulus"
}
guard ($badWidthRejected) : { throw "RSA workspace accepted incorrect widths" }
print(rsa_sign_sha256($msg, $pem1))
print(rsa_sign_sha256($msg, $pem8))
bool $ok = __joss_memory_check_integrity()
print($ok ? "true" : "false")
`, filepath.ToSlash(pkcs1Path), filepath.ToSlash(pkcs8Path), msg)

	srcPath := filepath.Join(dir, "rsa_pure_parity.joss")
	if err := os.WriteFile(srcPath, []byte(src), 0600); err != nil {
		t.Fatalf("write joss source: %v", err)
	}

	exeName := "rsa_pure_parity"
	if runtime.GOOS == "windows" {
		exeName += ".exe"
	}
	exePath := filepath.Join(dir, exeName)

	cli := wbBuildJossCLI(t)
	jit := exec.Command(cli, "run", srcPath)
	jit.Dir = dir
	jitOut, err := jit.CombinedOutput()
	if err != nil {
		t.Fatalf("JIT signing failed: %v\n%s", err, jitOut)
	}
	buildCmd := exec.Command(cli, "build", srcPath, "-o", exePath)
	buildCmd.Dir = dir
	if buildOut, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("joss build failed: %v\n%s", err, buildOut)
	}

	runCmd := exec.Command(exePath)
	runCmd.Dir = dir
	runOut, err := runCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("native binary failed: %v\n%s", err, runOut)
	}

	if string(runOut) != string(jitOut) {
		t.Fatal("RSA signing output differs between JIT and AOT")
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(runOut), "\r\n", "\n")), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 output lines, got %d:\n%q", len(lines), string(runOut))
	}
	if lines[0] != expectedSig {
		t.Fatalf("PKCS#1 signature mismatch:\n got: %q\nwant: %q", lines[0], expectedSig)
	}
	if lines[1] != expectedSig {
		t.Fatalf("PKCS#8 signature mismatch:\n got: %q\nwant: %q", lines[1], expectedSig)
	}
	if lines[2] != "true" {
		t.Fatalf("__joss_memory_check_integrity() returned %q, want \"true\"", lines[2])
	}
}
