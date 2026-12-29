package native_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNativeRSAPureParity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA-2048 key: %v", err)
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

	src := fmt.Sprintf(`
string $pem1 = file_get_contents("%s")
string $pem8 = file_get_contents("%s")
string $msg = "%s"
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
