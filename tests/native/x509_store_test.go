package native_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeX509Store(t *testing.T) {
	now := time.Now().UTC()
	newKey := func() *rsa.PrivateKey {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	newCA := func(serial int64, cn string, key *rsa.PrivateKey) (*x509.Certificate, []byte) {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			SignatureAlgorithm:    x509.SHA256WithRSA,
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			MaxPathLen:            1,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}

	caKey := newKey()
	caCert, caPEM := newCA(1, "Joss Test Root CA", caKey)

	leafKey := newKey()
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})

	unknownCAKey := newKey()
	_, _ = newCA(3, "Unrelated Root CA", unknownCAKey)

	workDir := t.TempDir()
	bundlePath := filepath.Join(workDir, "bundle.pem")
	leafPath := filepath.Join(workDir, "leaf.pem")
	if err := os.WriteFile(bundlePath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(leafPath, leafPEM, 0600); err != nil {
		t.Fatal(err)
	}

	const src = `
JossX509Store $store = new JossX509Store()
int $loaded = $store->loadSystemBundle()
guard ($loaded == 1 && $store->count() == 1) : {
    throw "Expected 1 loaded anchor, got " . strval($store->count())
}
string $leafPath = strval(env("JOSS_LEAF_PEM", ""))
JossX509RSA $leaf = JossX509Anchor::decode(JossOS::readFileBytes($leafPath, 65536))
guard ($store->findMatching("localhost", $leaf) == true) : {
    throw "Expected localhost certificate to match store"
}
guard ($store->findMatching("evil.example", $leaf) == false) : {
    throw "Expected evil.example to be rejected by store"
}
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("X509_STORE_OK\n")
`
	srcFile := filepath.Join(workDir, "main.joss")
	if err := os.WriteFile(srcFile, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}

	exePath, buildOut, err := wbBuildWithCLI(t, workDir, srcFile, "x509_store_test", "auto")
	if err != nil {
		t.Fatalf("build failed: %v\n%s", err, buildOut)
	}

	out, exitCode, err := wbRunBinary(t, exePath, workDir, []string{
		"JOSS_CA_BUNDLE=" + bundlePath,
		"JOSS_LEAF_PEM=" + leafPath,
	})
	if err != nil || exitCode != 0 {
		t.Fatalf("run failed (exit=%d): %v\n%s", exitCode, err, out)
	}
	if !strings.Contains(out, "X509_STORE_OK") {
		t.Fatalf("unexpected stdout: %q", out)
	}
}
