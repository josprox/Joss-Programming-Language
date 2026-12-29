package native_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type pureTLSFixture struct {
	caPEM   []byte
	tlsCert tls.Certificate
}

type countingListener struct {
	net.Listener
	accepts atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepts.Add(1)
	}
	return conn, err
}

func cleanPureTLSEnv(overrides ...string) []string {
	skip := map[string]bool{
		"JOSS_TLS_BACKEND": true,
		"JOSS_CA_BUNDLE":   true,
		"SSL_CERT_FILE":    true,
		"CURL_CA_BUNDLE":   true,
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

func linuxZeroOpenSSLCheckJoss() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return `
var $mapsFile = FileStream::open("/proc/self/maps", "r")
string $maps = ""
while (true) {
    string $chunk = $mapsFile->read(4096)
    (strlen($chunk) == 0) ? {
        break
    }
    $maps = $maps . $chunk
}
$mapsFile->close()
guard (strlen($maps) > 0) : {
    throw "/proc/self/maps read returned empty"
}
guard (str_contains($maps, "libssl") == false && str_contains($maps, "libcrypto") == false) : {
    throw "Unexpected OpenSSL library loaded in /proc/self/maps"
}
echo("maps_ok=true\n")
`
}

func mustGenerateRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate RSA-%d key: %v", bits, err)
	}
	return key
}

func mustGenerateECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA P-256 key: %v", err)
	}
	return key
}

func mustSignCert(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) ([]byte, *x509.Certificate) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatalf("create certificate (CN=%s): %v", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate (CN=%s): %v", tmpl.Subject.CommonName, err)
	}
	return der, cert
}

func mustEncodeKeyPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatalf("marshal EC private key: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	default:
		t.Fatalf("unsupported key type %T", key)
		return nil
	}
}

func newRSAFixture(t *testing.T, bits int, notBefore, notAfter time.Time, dnsNames []string, ips []net.IP) pureTLSFixture {
	t.Helper()
	now := time.Now().UTC()
	caKey := mustGenerateRSAKey(t, bits)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: fmt.Sprintf("Joss Test RSA-%d CA", bits)},
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, caCert := mustSignCert(t, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey := mustGenerateRSAKey(t, bits)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  false,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := mustSignCert(t, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	tlsCert, err := tls.X509KeyPair(leafPEM, mustEncodeKeyPEM(t, leafKey))
	if err != nil {
		t.Fatalf("x509 key pair: %v", err)
	}
	return pureTLSFixture{caPEM: caPEM, tlsCert: tlsCert}
}

func newECDSAFixture(t *testing.T, notBefore, notAfter time.Time, dnsNames []string, ips []net.IP) pureTLSFixture {
	t.Helper()
	now := time.Now().UTC()
	caKey := mustGenerateECDSAKey(t)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "Joss Test ECDSA P-256 CA"},
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, caCert := mustSignCert(t, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey := mustGenerateECDSAKey(t)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(12),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  false,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := mustSignCert(t, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	tlsCert, err := tls.X509KeyPair(leafPEM, mustEncodeKeyPEM(t, leafKey))
	if err != nil {
		t.Fatalf("x509 ECDSA key pair: %v", err)
	}
	return pureTLSFixture{caPEM: caPEM, tlsCert: tlsCert}
}

func newMixedChainFixture(t *testing.T) pureTLSFixture {
	t.Helper()
	now := time.Now().UTC()

	rootKey := mustGenerateRSAKey(t, 4096)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(21),
		Subject:               pkix.Name{CommonName: "Joss Test RSA-4096 Root CA"},
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, rootCert := mustSignCert(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})

	interKey := mustGenerateRSAKey(t, 4096)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(22),
		Subject:               pkix.Name{CommonName: "Joss Test RSA-4096 Intermediate CA"},
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	interDER, interCert := mustSignCert(t, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	interPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})

	leafKey := mustGenerateECDSAKey(t)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(23),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  false,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, _ := mustSignCert(t, leafTmpl, interCert, &leafKey.PublicKey, interKey)
	chainPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), interPEM...)

	tlsCert, err := tls.X509KeyPair(chainPEM, mustEncodeKeyPEM(t, leafKey))
	if err != nil {
		t.Fatalf("mixed chain key pair: %v", err)
	}
	return pureTLSFixture{caPEM: rootPEM, tlsCert: tlsCert}
}

func runPureHTTPSBinary(t *testing.T, workDir, name, src string, caPath string) string {
	t.Helper()
	srcFile := filepath.Join(workDir, "main.joss")
	if err := os.WriteFile(srcFile, []byte(src), 0600); err != nil {
		t.Fatalf("write main.joss: %v", err)
	}
	exePath, buildOut, err := wbBuildWithCLI(t, workDir, srcFile, name, "auto")
	if err != nil {
		t.Fatalf("build failed: %v\n%s", err, buildOut)
	}
	runCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, exePath)
	cmd.Dir = workDir
	cmd.Env = cleanPureTLSEnv("SSL_CERT_FILE=" + caPath)
	outBytes, err := cmd.CombinedOutput()
	out := string(outBytes)
	if err != nil {
		t.Fatalf("run failed (ctxErr=%v): %v\n%s", runCtx.Err(), err, out)
	}
	if !strings.Contains(out, "integrity=true") {
		t.Fatalf("missing integrity=true in stdout: %q", out)
	}
	if runtime.GOOS == "linux" && !strings.Contains(out, "maps_ok=true") {
		t.Fatalf("missing maps_ok=true in stdout: %q", out)
	}
	if !strings.Contains(out, "TLS_PURE_HTTPS_OK") {
		t.Fatalf("unexpected stdout: %q", out)
	}
	return out
}

func runPureHTTPSSuccessCase(t *testing.T, binName string, fix pureTLSFixture, minVer, maxVer uint16, expectVer uint16, expectedBody string, withPut bool, burstRequests int) uint16 {
	t.Helper()
	payload := []byte{
		0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n',
		0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R',
		0x00, 0xff, 0x80, 0x7f, 0x01, 0x02, 0x03, 0x04,
	}

	var mu sync.Mutex
	var putCalled bool
	var putCLCount int
	var putBody []byte
	var burstCount int
	var seenVersions []uint16
	var seenCiphers []uint16

	recordTLS := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.TLS != nil {
			seenVersions = append(seenVersions, r.TLS.Version)
			seenCiphers = append(seenCiphers, r.TLS.CipherSuite)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		recordTLS(r)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, expectedBody)
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		recordTLS(r)
		if r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		putCalled = true
		putCLCount = len(r.Header["Content-Length"])
		if putCLCount == 0 && r.ContentLength >= 0 {
			putCLCount = 1
		}
		putBody = body
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "uploaded")
	})
	mux.HandleFunc("/burst", func(w http.ResponseWriter, r *http.Request) {
		recordTLS(r)
		mu.Lock()
		burstCount++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{fix.tlsCert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
	}
	srv.StartTLS()
	defer srv.Close()

	workDir := t.TempDir()
	caPath := filepath.Join(workDir, "ca.pem")
	if err := os.WriteFile(caPath, fix.caPEM, 0600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}

	putSnippet := ""
	if withPut {
		binPath := filepath.Join(workDir, "sample.png")
		if err := os.WriteFile(binPath, payload, 0600); err != nil {
			t.Fatalf("write sample.png: %v", err)
		}
		putSnippet = fmt.Sprintf(`
string $body = file_get_contents(%q)
map $putRes = Http::request("PUT", %q, {
    "headers": {
        "Content-Type": "application/octet-stream",
        "Content-Length": strval(__joss_view_size($body))
    },
    "body": $body,
    "timeout": 10
})
guard (intval($putRes["status"]) == 200) : {
    throw "PUT failed with status " . strval($putRes["status"]) . " error=" . strval($putRes["error"])
}
`, filepath.ToSlash(binPath), srv.URL+"/upload")
	}

	burstSnippet := ""
	if burstRequests > 0 {
		burstSnippet = fmt.Sprintf(`
int $i = 0
while ($i < %d) {
    map $bRes = Http::request("GET", %q, {"timeout": 10})
    guard (intval($bRes["status"]) == 200) : {
        throw "Burst GET " . strval($i) . " failed with status " . strval($bRes["status"]) . " error=" . strval($bRes["error"])
    }
    $i = $i + 1
}
`, burstRequests, srv.URL+"/burst")
	}

	src := fmt.Sprintf(`
map $getRes = Http::request("GET", %q, {"timeout": 10})
guard (intval($getRes["status"]) == 200) : {
    throw "GET failed with status " . strval($getRes["status"]) . " error=" . strval($getRes["error"])
}
guard (strval($getRes["body"]) == %q) : {
    throw "Unexpected GET body: " . strval($getRes["body"])
}
%s
%s
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("integrity=true\n")
%s
echo("TLS_PURE_HTTPS_OK\n")
`, srv.URL+"/hello", expectedBody, putSnippet, burstSnippet, linuxZeroOpenSSLCheckJoss())

	runPureHTTPSBinary(t, workDir, binName, src, caPath)

	mu.Lock()
	defer mu.Unlock()
	if len(seenVersions) == 0 {
		t.Fatalf("expected at least one TLS request recorded by server")
	}
	for i, ver := range seenVersions {
		if ver != expectVer {
			t.Fatalf("request %d negotiated TLS version 0x%x, want 0x%x", i, ver, expectVer)
		}
	}
	if withPut {
		if !putCalled {
			t.Fatalf("expected PUT request to /upload")
		}
		if putCLCount != 1 {
			t.Fatalf("expected exactly 1 Content-Length header, got %d", putCLCount)
		}
		if !bytes.Equal(putBody, payload) {
			t.Fatalf("PUT body mismatch:\n got: %x\nwant: %x", putBody, payload)
		}
	}
	if burstCount != burstRequests {
		t.Fatalf("expected %d burst GET requests, got %d", burstRequests, burstCount)
	}
	return seenCiphers[0]
}

func TestNativeTLSPureHTTPSBinaryDownload(t *testing.T) {
	now := time.Now()
	fix := newRSAFixture(t, 2048, now.Add(-time.Hour), now.Add(time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	// Span several TLS records and a partial block, including NUL and high bytes.
	body := make([]byte, 128*1024+13)
	for i := range body {
		body[i] = byte(i ^ (i >> 11))
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		_, _ = w.Write(body)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{fix.tlsCert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}
	srv.StartTLS()
	defer srv.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, fix.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	src := fmt.Sprintf(`
map $res = Http::request("GET", %q)
guard (intval($res["status"]) == 200) : { throw "Image download failed" }
file_put_contents("download.bin", $res["body"])
print("integrity=" . strval(__joss_memory_check_integrity()))
%s
print("TLS_PURE_HTTPS_OK")
`, srv.URL+"/cover.png", linuxZeroOpenSSLCheckJoss())
	runPureHTTPSBinary(t, dir, "media", src, ca)
	got, err := os.ReadFile(filepath.Join(dir, "download.bin"))
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("download mismatch: got %d bytes, want %d, error %v", len(got), len(body), err)
	}
}

func TestNativeTLSPureHTTPS(t *testing.T) {
	now := time.Now().UTC()
	localDNS := []string{"localhost"}
	localIPs := []net.IP{net.ParseIP("127.0.0.1")}

	t.Run("RSA2048_TLS13", func(t *testing.T) {
		fix := newRSAFixture(t, 2048, now.Add(-time.Hour), now.Add(24*time.Hour), localDNS, localIPs)
		cipher := runPureHTTPSSuccessCase(t, "tls_pure_https_rsa_tls13", fix, tls.VersionTLS13, tls.VersionTLS13, tls.VersionTLS13, "hello-tls13", true, 10)
		t.Logf("negotiated TLS 1.3 cipher: %s (0x%04x)", tls.CipherSuiteName(cipher), cipher)
	})

	t.Run("ECDSAP256_TLS13", func(t *testing.T) {
		fix := newECDSAFixture(t, now.Add(-time.Hour), now.Add(24*time.Hour), localDNS, localIPs)
		cipher := runPureHTTPSSuccessCase(t, "tls_pure_https_ecdsa_tls13", fix, tls.VersionTLS13, tls.VersionTLS13, tls.VersionTLS13, "hello-ecdsa-tls13", true, 0)
		t.Logf("negotiated TLS 1.3 cipher: %s (0x%04x)", tls.CipherSuiteName(cipher), cipher)
	})

	t.Run("MixedChain_ECDSALeaf_RSA4096Intermediate_RSA4096Root_TLS13", func(t *testing.T) {
		fix := newMixedChainFixture(t)
		cipher := runPureHTTPSSuccessCase(t, "tls_pure_https_mixed_tls13", fix, tls.VersionTLS13, tls.VersionTLS13, tls.VersionTLS13, "hello-mixed-tls13", false, 0)
		t.Logf("negotiated TLS 1.3 cipher: %s (0x%04x)", tls.CipherSuiteName(cipher), cipher)
	})

	t.Run("RSA2048_TLS12_Fallback", func(t *testing.T) {
		fix := newRSAFixture(t, 2048, now.Add(-time.Hour), now.Add(24*time.Hour), localDNS, localIPs)
		cipher := runPureHTTPSSuccessCase(t, "tls_pure_https_rsa_tls12", fix, tls.VersionTLS12, tls.VersionTLS12, tls.VersionTLS12, "hello-rsa-tls12", true, 0)
		t.Logf("negotiated TLS 1.2 cipher: %s (0x%04x)", tls.CipherSuiteName(cipher), cipher)
	})

	t.Run("ECDSAP256_TLS12_Fallback", func(t *testing.T) {
		fix := newECDSAFixture(t, now.Add(-time.Hour), now.Add(24*time.Hour), localDNS, localIPs)
		cipher := runPureHTTPSSuccessCase(t, "tls_pure_https_ecdsa_tls12", fix, tls.VersionTLS12, tls.VersionTLS12, tls.VersionTLS12, "hello-ecdsa-tls12", false, 0)
		t.Logf("negotiated TLS 1.2 cipher: %s (0x%04x)", tls.CipherSuiteName(cipher), cipher)
	})

	t.Run("TLS13_AES128GCM", func(t *testing.T) {
		// Go's crypto/tls does not expose a CipherSuites override for TLS 1.3;
		// it selects TLS_AES_128_GCM_SHA256 automatically when hardware AES is
		// available and TLS_CHACHA20_POLY1305_SHA256 otherwise.
		fix := newRSAFixture(t, 2048, now.Add(-time.Hour), now.Add(24*time.Hour), localDNS, localIPs)
		cipher := runPureHTTPSSuccessCase(t, "tls_pure_https_tls13_cipher", fix, tls.VersionTLS13, tls.VersionTLS13, tls.VersionTLS13, "hello-tls13-cipher", false, 0)
		if cipher != tls.TLS_AES_128_GCM_SHA256 && cipher != tls.TLS_CHACHA20_POLY1305_SHA256 {
			t.Fatalf("unexpected TLS 1.3 cipher suite: %s (0x%04x)", tls.CipherSuiteName(cipher), cipher)
		}
		t.Logf("negotiated TLS 1.3 cipher against standard httptest server: %s (0x%04x)", tls.CipherSuiteName(cipher), cipher)
	})

	t.Run("RejectsInvalidCertWithoutFallback", func(t *testing.T) {
		caKey := mustGenerateRSAKey(t, 2048)
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(100),
			Subject:               pkix.Name{CommonName: "Joss Trusted Test CA"},
			SignatureAlgorithm:    x509.SHA256WithRSA,
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
		caDER, caCert := mustSignCert(t, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		trustedCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

		makeSignedCert := func(serial int64, notBefore, notAfter time.Time, dns []string, ips []net.IP) tls.Certificate {
			leafKey := mustGenerateRSAKey(t, 2048)
			leafTmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(serial),
				Subject:               pkix.Name{CommonName: dns[0]},
				DNSNames:              dns,
				IPAddresses:           ips,
				SignatureAlgorithm:    x509.SHA256WithRSA,
				NotBefore:             notBefore,
				NotAfter:              notAfter,
				IsCA:                  false,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageDigitalSignature,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			leafDER, _ := mustSignCert(t, leafTmpl, caCert, &leafKey.PublicKey, caKey)
			leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
			pair, err := tls.X509KeyPair(leafPEM, mustEncodeKeyPEM(t, leafKey))
			if err != nil {
				t.Fatalf("x509 key pair: %v", err)
			}
			return pair
		}

		expiredCert := makeSignedCert(101, now.Add(-24*time.Hour), now.Add(-time.Hour), localDNS, localIPs)
		wrongHostCert := makeSignedCert(102, now.Add(-time.Hour), now.Add(24*time.Hour), []string{"wrong.example"}, nil)
		untrustedFix := newRSAFixture(t, 2048, now.Add(-time.Hour), now.Add(24*time.Hour), localDNS, localIPs)

		type invalidServer struct {
			label    string
			srv      *httptest.Server
			listener *countingListener
			hit      atomic.Bool
		}
		startInvalid := func(label string, cert tls.Certificate) *invalidServer {
			is := &invalidServer{label: label}
			mux := http.NewServeMux()
			mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
				is.hit.Store(true)
				_, _ = io.WriteString(w, "should-not-succeed")
			})
			rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen (%s): %v", label, err)
			}
			is.listener = &countingListener{Listener: rawLn}
			srv := httptest.NewUnstartedServer(mux)
			srv.Listener = is.listener
			srv.TLS = &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS13,
			}
			srv.StartTLS()
			is.srv = srv
			t.Cleanup(srv.Close)
			return is
		}

		servers := []*invalidServer{
			startInvalid("expired", expiredCert),
			startInvalid("wrong_host", wrongHostCert),
			startInvalid("untrusted_ca", untrustedFix.tlsCert),
		}

		workDir := t.TempDir()
		caPath := filepath.Join(workDir, "ca.pem")
		if err := os.WriteFile(caPath, trustedCAPEM, 0600); err != nil {
			t.Fatalf("write ca.pem: %v", err)
		}

		var checks strings.Builder
		for _, is := range servers {
			fmt.Fprintf(&checks, `
map $res_%s = Http::request("GET", %q, {"timeout": 10})
guard (intval($res_%s["status"]) == 0) : {
    throw "Expected %s cert to fail, got status " . strval($res_%s["status"])
}
guard (strlen(trim(strval($res_%s["error"]))) > 0) : {
    throw "Expected non-empty error for %s cert"
}
`, is.label, is.srv.URL+"/check", is.label, is.label, is.label, is.label, is.label)
		}

		src := fmt.Sprintf(`
%s
guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("integrity=true\n")
%s
echo("TLS_PURE_HTTPS_OK\n")
`, checks.String(), linuxZeroOpenSSLCheckJoss())

		runPureHTTPSBinary(t, workDir, "tls_pure_https_reject_invalid", src, caPath)

		for _, is := range servers {
			if is.hit.Load() {
				t.Fatalf("invalid cert server %q accepted an HTTP request", is.label)
			}
			if got := is.listener.accepts.Load(); got != 1 {
				t.Fatalf("invalid cert server %q saw %d TCP connections, want 1 (must not fall back to TLS 1.2)", is.label, got)
			}
		}
	})
}
