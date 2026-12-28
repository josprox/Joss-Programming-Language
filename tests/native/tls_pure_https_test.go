package native_test

import (
	"bytes"
	"context"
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
	"testing"
	"time"
)

func TestNativeTLSPureHTTPS(t *testing.T) {
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate ca rsa key: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Joss Test CA"},
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate server rsa key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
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
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	tlsCert, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		t.Fatalf("x509 key pair: %v", err)
	}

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

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "hello-tls13")
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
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
		mu.Lock()
		burstCount++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	defer srv.Close()

	workDir := t.TempDir()
	caPath := filepath.Join(workDir, "ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatalf("write ca.pem: %v", err)
	}
	binPath := filepath.Join(workDir, "sample.png")
	if err := os.WriteFile(binPath, payload, 0600); err != nil {
		t.Fatalf("write sample.png: %v", err)
	}

	mapsCheck := ""
	if runtime.GOOS == "linux" {
		mapsCheck = `
string $maps = file_get_contents("/proc/self/maps")
guard (str_contains($maps, "libssl") == false && str_contains($maps, "libcrypto") == false) : {
    throw "Unexpected OpenSSL library loaded in /proc/self/maps"
}
echo("maps_ok=true\n")
`
	}

	src := fmt.Sprintf(`
map $getRes = Http::request("GET", %q, {"timeout": 10})
guard (intval($getRes["status"]) == 200) : {
    throw "GET failed with status " . strval($getRes["status"]) . " error=" . strval($getRes["error"])
}
guard (strval($getRes["body"]) == "hello-tls13") : {
    throw "Unexpected GET body: " . strval($getRes["body"])
}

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

int $i = 0
while ($i < 10) {
    map $bRes = Http::request("GET", %q, {"timeout": 10})
    guard (intval($bRes["status"]) == 200) : {
        throw "Burst GET " . strval($i) . " failed with status " . strval($bRes["status"]) . " error=" . strval($bRes["error"])
    }
    $i = $i + 1
}

guard (__joss_memory_check_integrity() == true) : {
    throw "Memory integrity check failed"
}
echo("integrity=true\n")
%s
echo("TLS_PURE_HTTPS_OK\n")
`, srv.URL+"/hello", filepath.ToSlash(binPath), srv.URL+"/upload", srv.URL+"/burst", mapsCheck)

	srcFile := filepath.Join(workDir, "main.joss")
	if err := os.WriteFile(srcFile, []byte(src), 0600); err != nil {
		t.Fatalf("write main.joss: %v", err)
	}

	exePath, buildOut, err := wbBuildWithCLI(t, workDir, srcFile, "tls_pure_https_test", "auto")
	if err != nil {
		t.Fatalf("build failed: %v\n%s", err, buildOut)
	}

	runCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, exePath)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(),
		"SSL_CERT_FILE="+caPath,
		"JOSS_TLS_BACKEND=pure",
	)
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

	mu.Lock()
	defer mu.Unlock()
	if !putCalled {
		t.Fatalf("expected PUT request to /upload")
	}
	if putCLCount != 1 {
		t.Fatalf("expected exactly 1 Content-Length header, got %d", putCLCount)
	}
	if !bytes.Equal(putBody, payload) {
		t.Fatalf("PUT body mismatch:\n got: %x\nwant: %x", putBody, payload)
	}
	if burstCount != 10 {
		t.Fatalf("expected 10 burst GET requests, got %d", burstCount)
	}
}
