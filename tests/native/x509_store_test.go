package native_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func x509TestRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d key: %v", bits, err)
	}
	return key
}

func x509TestECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA P-256 key: %v", err)
	}
	return key
}

func x509TestSign(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatalf("create certificate (CN=%s): %v", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate (CN=%s): %v", tmpl.Subject.CommonName, err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func x509CleanBundleEnv(overrides ...string) []string {
	skip := map[string]bool{
		"JOSS_CA_BUNDLE": true,
		"SSL_CERT_FILE":  true,
		"CURL_CA_BUNDLE": true,
	}
	env := make([]string, 0, len(os.Environ())+len(overrides))
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if skip[key] {
			continue
		}
		env = append(env, entry)
	}
	return append(env, overrides...)
}

func runX509StoreProgram(t *testing.T, name, src string, envOverrides []string, wantMarker string) {
	t.Helper()
	workDir := t.TempDir()
	srcFile := filepath.Join(workDir, "main.joss")
	if err := os.WriteFile(srcFile, []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	exePath, buildOut, err := wbBuildWithCLI(t, workDir, srcFile, name, "auto")
	if err != nil {
		t.Fatalf("build failed: %v\n%s", err, buildOut)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exePath)
	cmd.Dir = workDir
	cmd.Env = x509CleanBundleEnv(envOverrides...)
	outBytes, err := cmd.CombinedOutput()
	out := string(outBytes)
	if err != nil {
		t.Fatalf("run failed (ctxErr=%v): %v\n%s", ctx.Err(), err, out)
	}
	if !strings.Contains(out, wantMarker) {
		t.Fatalf("missing %q in stdout: %q", wantMarker, out)
	}
}

func TestNativeX509Store(t *testing.T) {
	now := time.Now().UTC()

	newRSACA := func(serial int64, cn string, bits int, maxPathLen int, maxPathLenZero bool) (*rsa.PrivateKey, *x509.Certificate, []byte) {
		t.Helper()
		key := x509TestRSAKey(t, bits)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			SignatureAlgorithm:    x509.SHA256WithRSA,
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			MaxPathLen:            maxPathLen,
			MaxPathLenZero:        maxPathLenZero,
		}
		cert, pemBytes := x509TestSign(t, tmpl, tmpl, &key.PublicKey, key)
		return key, cert, pemBytes
	}

	newECDSACA := func(serial int64, cn string) (*ecdsa.PrivateKey, *x509.Certificate, []byte) {
		t.Helper()
		key := x509TestECDSAKey(t)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			MaxPathLen:            1,
		}
		cert, pemBytes := x509TestSign(t, tmpl, tmpl, &key.PublicKey, key)
		return key, cert, pemBytes
	}

	t.Run("RSA2048", func(t *testing.T) {
		caKey, caCert, caPEM := newRSACA(1, "Joss Test Root CA", 2048, 1, false)
		leafKey := x509TestRSAKey(t, 2048)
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
		_, leafPEM := x509TestSign(t, leafTmpl, caCert, &leafKey.PublicKey, caKey)

		_, _, unknownCAPEM := newRSACA(3, "Unrelated Root CA", 2048, 1, false)

		workDir := t.TempDir()
		bundlePath := filepath.Join(workDir, "bundle.pem")
		unknownPath := filepath.Join(workDir, "unknown.pem")
		leafPath := filepath.Join(workDir, "leaf.pem")
		if err := os.WriteFile(bundlePath, caPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unknownPath, unknownCAPEM, 0600); err != nil {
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
JossX509Store $unknownStore = new JossX509Store()
$unknownStore->addPEMBundle(file_get_contents(strval(env("JOSS_UNKNOWN_PEM", ""))))
guard ($unknownStore->findMatching("localhost", $leaf) == false) : {
    throw "Expected unrelated CA to reject localhost leaf"
}
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("X509_STORE_OK\n")
`
		runX509StoreProgram(t, "x509_store_rsa2048", src, []string{
			"JOSS_CA_BUNDLE=" + bundlePath,
			"JOSS_UNKNOWN_PEM=" + unknownPath,
			"JOSS_LEAF_PEM=" + leafPath,
		}, "X509_STORE_OK")
	})

	t.Run("ECDSAP256", func(t *testing.T) {
		caKey, caCert, caPEM := newECDSACA(11, "Joss Test ECDSA P-256 Root CA")
		leafKey := x509TestECDSAKey(t)
		leafTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(12),
			Subject:               pkix.Name{CommonName: "localhost"},
			DNSNames:              []string{"localhost"},
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		_, leafPEM := x509TestSign(t, leafTmpl, caCert, &leafKey.PublicKey, caKey)
		_, _, unknownCAPEM := newECDSACA(13, "Unrelated ECDSA Root CA")

		workDir := t.TempDir()
		bundlePath := filepath.Join(workDir, "ecdsa_ca.pem")
		unknownPath := filepath.Join(workDir, "ecdsa_unknown.pem")
		leafPath := filepath.Join(workDir, "ecdsa_leaf.pem")
		if err := os.WriteFile(bundlePath, caPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unknownPath, unknownCAPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(leafPath, leafPEM, 0600); err != nil {
			t.Fatal(err)
		}

		const src = `
JossX509Store $store = new JossX509Store()
int $loaded = $store->loadSystemBundle()
guard ($loaded == 1 && $store->count() == 1) : {
    throw "Expected 1 ECDSA anchor, got " . strval($store->count())
}
JossX509RSA $leaf = JossX509Anchor::decode(JossOS::readFileBytes(strval(env("JOSS_LEAF_PEM", "")), 65536))
guard ($leaf->keyType == "ecdsa_p256") : {
    throw "Expected ecdsa_p256 leaf keyType, got " . $leaf->keyType
}
guard ($store->findMatching("localhost", $leaf) == true) : {
    throw "Expected ECDSA P-256 localhost leaf to match store"
}
guard ($store->findMatching("evil.example", $leaf) == false) : {
    throw "Expected ECDSA P-256 leaf to reject evil.example"
}
$store->verifyServerChain([$leaf], "localhost", time())
JossX509Store $unknownStore = new JossX509Store()
$unknownStore->addPEMBundle(file_get_contents(strval(env("JOSS_UNKNOWN_PEM", ""))))
guard ($unknownStore->findMatching("localhost", $leaf) == false) : {
    throw "Expected unrelated ECDSA CA to reject leaf"
}
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("X509_STORE_ECDSA_OK\n")
`
		runX509StoreProgram(t, "x509_store_ecdsa", src, []string{
			"JOSS_CA_BUNDLE=" + bundlePath,
			"JOSS_UNKNOWN_PEM=" + unknownPath,
			"JOSS_LEAF_PEM=" + leafPath,
		}, "X509_STORE_ECDSA_OK")
	})

	t.Run("ECDSAP256SignedByP384", func(t *testing.T) {
		root, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		fix := newSignedHTTPSFixture(t, "Joss P-384 Root", root, x509TestECDSAKey(t), x509.ECDSAWithSHA384, now.Add(-time.Hour), now.Add(24*time.Hour), []string{"localhost"}, nil)
		dir := t.TempDir()
		bundle := filepath.Join(dir, "ca.pem")
		leaf := filepath.Join(dir, "leaf.pem")
		if err := os.WriteFile(bundle, fix.caPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(leaf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fix.tlsCert.Certificate[0]}), 0600); err != nil {
			t.Fatal(err)
		}
		const src = `
JossX509Store $store = new JossX509Store()
guard ($store->loadSystemBundle() == 1) : { throw "P-384 trust anchor not loaded" }
JossX509RSA $leaf = JossX509Anchor::decode(JossOS::readFileBytes(strval(env("JOSS_LEAF_PEM", "")), 65536))
guard ($leaf->keyType == "ecdsa_p256" && $leaf->sigAlg == "ecdsa_sha384") : { throw "Wrong key or signature algorithm" }
$store->verifyServerChain([$leaf], "localhost", time())
echo("X509_STORE_P384_OK\n")
`
		runX509StoreProgram(t, "x509_store_p384", src, []string{"JOSS_CA_BUNDLE=" + bundle, "JOSS_LEAF_PEM=" + leaf}, "X509_STORE_P384_OK")
	})

	t.Run("MixedChain_RSA4096Root_RSA4096Intermediate_ECDSALeaf", func(t *testing.T) {
		rootKey, rootCert, rootPEM := newRSACA(21, "Joss Test RSA-4096 Root CA", 4096, 1, false)

		interKey := x509TestRSAKey(t, 4096)
		interTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(22),
			Subject:               pkix.Name{CommonName: "Joss Test RSA-4096 Intermediate CA"},
			SignatureAlgorithm:    x509.SHA256WithRSA,
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			MaxPathLen:            0,
			MaxPathLenZero:        true,
		}
		interCert, interPEM := x509TestSign(t, interTmpl, rootCert, &interKey.PublicKey, rootKey)

		leafKey := x509TestECDSAKey(t)
		leafTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(23),
			Subject:               pkix.Name{CommonName: "localhost"},
			DNSNames:              []string{"localhost"},
			SignatureAlgorithm:    x509.SHA256WithRSA,
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		_, leafPEM := x509TestSign(t, leafTmpl, interCert, &leafKey.PublicKey, interKey)

		workDir := t.TempDir()
		rootPath := filepath.Join(workDir, "root.pem")
		interPath := filepath.Join(workDir, "inter.pem")
		leafPath := filepath.Join(workDir, "leaf.pem")
		if err := os.WriteFile(rootPath, rootPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(interPath, interPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(leafPath, leafPEM, 0600); err != nil {
			t.Fatal(err)
		}

		const src = `
JossX509Store $store = new JossX509Store()
int $loaded = $store->loadSystemBundle()
guard ($loaded == 1 && $store->count() == 1) : {
    throw "Expected 1 RSA-4096 root anchor, got " . strval($store->count())
}
JossX509RSA $leaf = JossX509Anchor::decode(JossOS::readFileBytes(strval(env("JOSS_LEAF_PEM", "")), 65536))
JossX509RSA $inter = JossX509Anchor::decode(JossOS::readFileBytes(strval(env("JOSS_INTER_PEM", "")), 65536))
guard ($leaf->keyType == "ecdsa_p256" && $inter->keyType == "rsa") : {
    throw "Unexpected key types in mixed chain: leaf=" . $leaf->keyType . " inter=" . $inter->keyType
}
int $now = time()
JossX509RSA $verified = $store->verifyServerChain([$leaf, $inter], "localhost", $now)
guard ($verified->sameCert($leaf)) : {
    throw "Verified leaf did not match expected leaf certificate"
}
bool $badHostRejected = false
try {
    $store->verifyServerChain([$leaf, $inter], "evil.example", $now)
} catch ($err) {
    $badHostRejected = true
}
guard ($badHostRejected) : {
    throw "Expected mixed chain to reject evil.example"
}
bool $missingInterRejected = false
try {
    $store->verifyServerChain([$leaf], "localhost", $now)
} catch ($err) {
    $missingInterRejected = true
}
guard ($missingInterRejected) : {
    throw "Expected mixed chain without intermediate to fail verification"
}
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("X509_STORE_MIXED_OK\n")
`
		runX509StoreProgram(t, "x509_store_mixed", src, []string{
			"JOSS_CA_BUNDLE=" + rootPath,
			"JOSS_INTER_PEM=" + interPath,
			"JOSS_LEAF_PEM=" + leafPath,
		}, "X509_STORE_MIXED_OK")
	})

	t.Run("SelfSignedECDSAP256LeafAnchor", func(t *testing.T) {
		key := x509TestECDSAKey(t)
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(31),
			Subject:               pkix.Name{CommonName: "localhost"},
			DNSNames:              []string{"localhost"},
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			IsCA:                  false,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		_, selfPEM := x509TestSign(t, tmpl, tmpl, &key.PublicKey, key)

		workDir := t.TempDir()
		selfPath := filepath.Join(workDir, "self_ecdsa.pem")
		if err := os.WriteFile(selfPath, selfPEM, 0600); err != nil {
			t.Fatal(err)
		}

		const src = `
JossX509Store $store = new JossX509Store()
int $loaded = $store->loadSystemBundle()
guard ($loaded == 1 && $store->count() == 1) : {
    throw "Expected 1 self-signed ECDSA leaf anchor, got " . strval($store->count())
}
JossX509RSA $leaf = JossX509Anchor::decode(JossOS::readFileBytes(strval(env("JOSS_LEAF_PEM", "")), 65536))
guard ($leaf->keyType == "ecdsa_p256") : {
    throw "Expected ecdsa_p256 self-signed leaf"
}
guard ($store->findMatching("localhost", $leaf) == true) : {
    throw "Expected self-signed ECDSA P-256 leaf anchor to match localhost"
}
guard ($store->findMatching("evil.example", $leaf) == false) : {
    throw "Expected self-signed ECDSA P-256 leaf anchor to reject evil.example"
}
$store->verifyServerChain([$leaf], "localhost", time())
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("X509_STORE_SELF_ECDSA_OK\n")
`
		runX509StoreProgram(t, "x509_store_self_ecdsa", src, []string{
			"JOSS_CA_BUNDLE=" + selfPath,
			"JOSS_LEAF_PEM=" + selfPath,
		}, "X509_STORE_SELF_ECDSA_OK")
	})

	t.Run("DefaultStoreAndEmbeddedRoots", func(t *testing.T) {
		t.Setenv("JOSS_CA_BUNDLE", "")
		t.Setenv("SSL_CERT_FILE", "")
		t.Setenv("CURL_CA_BUNDLE", "")

		// An issuer may copy a trusted Subject DER without having its key.
		// The name index must never turn such a certificate into an anchor.
		index, err := os.ReadFile(filepath.Join("..", "..", "std", "auth", "ca_subjects.joss"))
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(string(index), "\"")
		if len(parts) < 3 {
			t.Fatal("missing embedded subject")
		}
		subject, err := base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		impostor := x509TestRSAKey(t, 2048)
		parent := &x509.Certificate{
			SerialNumber: big.NewInt(77), RawSubject: subject, IsCA: true,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(78), Subject: pkix.Name{CommonName: "localhost"},
			DNSNames: []string{"localhost"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		_, badPEM := x509TestSign(t, leaf, parent, &x509TestECDSAKey(t).PublicKey, impostor)
		badPath := filepath.Join(t.TempDir(), "impostor.pem")
		if err := os.WriteFile(badPath, badPEM, 0600); err != nil {
			t.Fatal(err)
		}
		const src = `
JossX509Store $defaultStore = JossX509Store::defaultStore()
guard ($defaultStore->count() > 0) : {
    throw "Expected defaultStore() to load at least 1 anchor without env overrides, got " . strval($defaultStore->count())
}
array<string> $embedded = __joss_embedded_ca_bundle_pems()
guard (count($embedded) == 82) : {
    throw "Expected 82 embedded CA PEM blocks, got " . strval(count($embedded))
}
array<string> $subjects = __joss_embedded_ca_subjects()
guard (count($subjects) == count($embedded)) : { throw "Embedded index length mismatch" }
JossX509RSA $impostor = JossX509Anchor::load(strval(env("JOSS_IMPOSTOR_PEM", "")))
array<int> $candidates = JossX509Store::matchingSubjects($subjects, [$impostor])
guard (count($candidates) > 0 && $candidates[0] == 0) : { throw "Issuer was not indexed" }
guard (!$defaultStore->findMatching("localhost", $impostor)) : { throw "A matching issuer name did not prove trust" }
int $index = 0
foreach ($embedded as $block) {
    JossBytes $bytes = new JossBytes()
    $bytes->data = __joss_view_bytes($block)
    $bytes->len = count($bytes->data)
    JossX509RSA $anchor = JossX509Anchor::decode($bytes)
    own<JossBuffer> $der = new JossBuffer(64)
    $der->appendBytes($anchor->subjectBytes())
    guard (base64_encode($der->toString()) == $subjects[$index]) : { throw "Subject DER index mismatch at " . strval($index) }
    array<int> $matches = JossX509Store::matchingSubjects(["unrelated", $subjects[$index], $subjects[$index]], [$anchor])
    guard (count($matches) == 2 && $matches[0] == 1 && $matches[1] == 2) : { throw "Lost duplicate embedded subject" }
    $index++
}
JossX509Store $embeddedStore = new JossX509Store()
JossX509Store $partial = new JossX509Store()
string $bad = "-----BEGIN CERTIFICATE-----\nAA?=\n-----END CERTIFICATE-----\n"
string $truncated = "-----BEGIN CERTIFICATE-----\nAAAA"
guard ($partial->addPEMBundle("") == 0 && $partial->addPEMBundle($bad) == 0 && $partial->addPEMBundle($truncated) == 0) : {
    throw "Malformed PEM accepted"
}
guard ($partial->addPEMBundle($bad . $embedded[0] . $bad . $embedded[81] . $truncated) == 2 && $partial->count() == 2) : {
    throw "PEM bundle lost valid neighbors or accepted an incomplete certificate"
}
int $embeddedLoaded = 0
foreach ($embedded as $pemBlock) {
    $embeddedLoaded += $embeddedStore->addPEMBundle($pemBlock)
}
guard ($embeddedLoaded == 82 && $embeddedStore->count() == 82) : {
    throw "Expected all 82 embedded CA roots to load, loaded=" . strval($embeddedLoaded) . " count=" . strval($embeddedStore->count())
}
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("X509_STORE_DEFAULT_OK\n")
`
		runX509StoreProgram(t, "x509_store_default", src, []string{"JOSS_IMPOSTOR_PEM=" + badPath}, "X509_STORE_DEFAULT_OK")
	})
}
