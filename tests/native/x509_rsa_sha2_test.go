package native_test

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sha2Literal(b []byte) string {
	return strings.ReplaceAll(fmt.Sprint(b), " ", ",")
}

func runSHA2Probe(t *testing.T, source string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "sha2.joss")
	if err := os.WriteFile(path, []byte(source+"\nprint(\"SHA2_OK\")\n"), 0600); err != nil {
		t.Fatal(err)
	}
	bin, log, err := wbBuildWithCLI(t, dir, path, "sha2", "native")
	if err != nil {
		t.Fatalf("build: %v\n%s", err, log)
	}
	var want []byte
	for _, cmd := range []*exec.Cmd{exec.Command(wbBuildJossCLI(t), "run", path), exec.Command(bin)} {
		cmd.Dir = dir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil || stderr.Len() != 0 || strings.TrimSpace(string(out)) != "SHA2_OK" || (want != nil && !bytes.Equal(out, want)) {
			t.Fatalf("%s: %v stdout=%q stderr=%q", cmd, err, out, stderr.String())
		}
		want = out
	}
}

func TestNativeTLS13TranscriptSHA384(t *testing.T) {
	var src strings.Builder
	src.WriteString("var $ctx = __joss_tls13_transcript(4866)\n")
	var msg []byte
	for i, n := range []int{0, 1, 111, 112, 113, 127, 128, 129, 239, 240, 255, 256, 257, 640, 640, 692} {
		start := len(msg)
		for len(msg) < n {
			msg = append(msg, byte(197*len(msg)+91))
		}
		fmt.Fprintf(&src, "array<int> $part%d = %s\n$ctx->add($part%d)\n", i, sha2Literal(msg[start:]), i)
		if n > start {
			fmt.Fprintf(&src, "$part%d[0] = 0\n", i)
		}
		digest := sha512.Sum384(msg)
		fmt.Fprintf(&src, "guard (JossX509RSA::sameBytes($ctx->digest(), %s)) : { throw \"SHA384 transcript length %d\" }\n", sha2Literal(digest[:]), n)
	}
	runSHA2Probe(t, src.String())
}

func TestNativeSHA384And512(t *testing.T) {
	// FIPS 180-4 examples and both sides of the 128-bit length padding boundary.
	var src strings.Builder
	messages := [][]byte{nil, []byte("abc"), bytes.Repeat([]byte{0xff}, 111), []byte("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"), bytes.Repeat([]byte{128}, 128), bytes.Repeat([]byte{0x5a}, 257)}
	// Distinct bytes across halves and blocks, including the second padding boundary.
	for _, n := range []int{112, 113, 127, 129, 239, 240, 241, 255, 256} {
		msg := make([]byte, n)
		for j := range msg {
			msg[j] = byte(197*j + 91)
		}
		messages = append(messages, msg)
	}
	for i, msg := range messages {
		d384 := sha512.Sum384(msg)
		d512 := sha512.Sum512(msg)
		fmt.Fprintf(&src, "array<int> $msg%d = %s\n", i, sha2Literal(msg))
		for _, digest := range [][]byte{d384[:], d512[:]} {
			bits := 8 * len(digest)
			fmt.Fprintf(&src, `guard (JossX509RSA::sameBytes(__joss_sha%d_bytes($msg%d), %s)) : { throw "SHA%d length %d" }
`, bits, i, sha2Literal(digest), bits, len(msg))
		}
	}
	for _, n := range []int{20, 128, 131} {
		key := bytes.Repeat([]byte{11}, n)
		msg := []byte("Hi There")
		h := hmac.New(sha512.New384, key)
		h.Write(msg)
		fmt.Fprintf(&src, `guard (JossX509RSA::sameBytes(__joss_hmac_sha384_bytes(%s, %s), %s)) : { throw "HMAC-SHA384 key length %d" }
`, sha2Literal(key), sha2Literal(msg), sha2Literal(h.Sum(nil)), n)
	}
	runSHA2Probe(t, src.String())
}

func TestNativeX509StoreRSASHA2(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var src strings.Builder
	src.WriteString(`
private func certificate(array<int> $data): JossX509RSA {
    JossBytes $der = new JossBytes()
    foreach ($data as $byte) {
        $der->writeU8($byte)
    }
    return new JossX509RSA($der)
}
private func requireSignature(array<int> $data): void {
    JossX509RSA $issuer = certificate($data)
    guard ($issuer->verifySignature($issuer)) : { throw "Rejected valid " . $issuer->sigAlg }
    int $last = count($data) - 1
    $data[$last] = __joss_bit_xor($data[$last], 1)
    JossX509RSA $modified = certificate($data)
    guard (!$modified->verifySignature($issuer)) : { throw "Accepted tampered " . $issuer->sigAlg }
}
private func requireMalformed(array<int> $data, string $expected): void {
    try {
        certificate($data)
    } catch ($error) {
        guard (strval($error) == $expected) : { throw strval($error) }
        return
    }
    throw "Accepted malformed PSS parameters"
}
`)
	for _, alg := range []x509.SignatureAlgorithm{x509.SHA384WithRSA, x509.SHA512WithRSA, x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS} {
		cert := &x509.Certificate{SerialNumber: big.NewInt(42), SignatureAlgorithm: alg, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(3600, 0)}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&src, "requireSignature(%s)\n", sha2Literal(der))
		if alg == x509.SHA384WithRSAPSS {
			for _, mutation := range []struct {
				pattern     []byte
				offset      int
				replacement byte
				reason      string
			}{
				{[]byte{0xa2, 3, 2, 1, 48}, 4, 47, "Invalid X.509 PSS parameters"},
				{[]byte{6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 2, 5, 0, 0xa2, 3, 2, 1, 48}, 10, 1, "Invalid X.509 PSS mask"},
			} {
				if bytes.Count(der, mutation.pattern) != 2 {
					t.Fatal("unexpected PSS encoding")
				}
				changed := bytes.Clone(mutation.pattern)
				changed[mutation.offset] = mutation.replacement
				fmt.Fprintf(&src, "requireMalformed(%s, %q)\n", sha2Literal(bytes.ReplaceAll(der, mutation.pattern, changed)), mutation.reason)
			}
			fmt.Fprintf(&src, "JossX509RSA $rsa = certificate(%s)\n", sha2Literal(der))
		}
	}
	// The negotiated cipher suite selects the transcript hash independently
	// of the RSA signature hash used in CertificateVerify.
	for _, length := range []int{32, 48} {
		transcript := bytes.Repeat([]byte{0xa5}, length)
		msg := append([]byte(strings.Repeat(" ", 64)+"TLS 1.3, server CertificateVerify\x00"), transcript...)
		digest := sha512.Sum384(msg)
		for _, salt := range []int{47, 48} {
			sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA384, digest[:], &rsa.PSSOptions{SaltLength: salt})
			if err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&src, `guard ($rsa->verifyTLSCertificateVerify(%s, %s, 2053) == %t) : { throw "PSS384 transcript %d salt %d" }
`, sha2Literal(transcript), sha2Literal(sig), salt == 48, length, salt)
		}
	}
	runSHA2Probe(t, src.String())
}
