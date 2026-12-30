package native_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Run explicitly so the 13 cold processes per version do not slow ordinary CI.
// A reference CLI, when supplied, uses the same CA, key, payload and listener.
func TestBenchmark_MediaBaseline(t *testing.T) {
	if os.Getenv("JOSS_PERF_BASELINE") != "1" {
		t.Skip("opt in with JOSS_PERF_BASELINE=1")
	}
	now := time.Now()
	fix := newRSAFixture(t, 2048, now.Add(-time.Hour), now.Add(time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	key := mustGenerateRSAKey(t, 2048)
	digest := sha256.Sum256([]byte("sample media request"))
	body := make([]byte, 512*1024)
	for i := range body {
		body[i] = byte(i ^ (i >> 11))
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 || r.Method != "GET" || r.URL.Path != "/media" {
			t.Error("unexpected TLS request")
			http.Error(w, "bad request", 400)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if _, err := w.Write(body); err != nil {
			t.Error(err)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{fix.tlsCert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}
	srv.StartTLS()
	defer srv.Close()
	dir := t.TempDir()
	src := fmt.Sprintf(`
string $key = file_get_contents("key.pem")
string $message = "sample media request"
float $t0 = microtime(true)
int $monoRsaStartNs = __joss_clock_monotonic_ns()
string $signature = rsa_sign_sha256($message, $key)
int $monoRsaEndNs = __joss_clock_monotonic_ns()
float $t1 = microtime(true)
int $monoHttpsStartNs = __joss_clock_monotonic_ns()
map $res = Http::request("GET", %q)
int $monoHttpsEndNs = __joss_clock_monotonic_ns()
float $t2 = microtime(true)
guard ($monoRsaStartNs >= 0 && $monoRsaEndNs >= 0 && $monoHttpsStartNs >= 0 && $monoHttpsEndNs >= 0 && $monoRsaStartNs < $monoRsaEndNs && $monoRsaEndNs <= $monoHttpsStartNs && $monoHttpsStartNs < $monoHttpsEndNs) : { throw "invalid monotonic clock samples" }
guard (intval($res["status"]) == 200) : { throw "download failed" }
print($signature)
print(strval($t1 - $t0))
print(strval($t2 - $t1))
print(Memory::rss())
print(strval($monoRsaEndNs - $monoRsaStartNs))
print(strval($monoHttpsEndNs - $monoHttpsStartNs))
file_put_contents("download.bin", $res["body"])
guard (__joss_memory_check_integrity()) : { throw "memory integrity failed" }
`, srv.URL+"/media")
	for file, data := range map[string][]byte{"main.joss": []byte(src), "ca.pem": fix.caPEM, "key.pem": mustEncodeKeyPEM(t, key)} {
		if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	clis := []string{buildPerfCLI(t)}
	if ref := os.Getenv("JOSS_PERF_REFERENCE"); ref != "" {
		if !filepath.IsAbs(ref) {
			t.Fatal("JOSS_PERF_REFERENCE must be absolute")
		}
		clis = append(clis, ref)
	}
	var bins []string
	for i, cli := range clis {
		path := filepath.Join(dir, fmt.Sprintf("media%d", i))
		if runtime.GOOS == "windows" {
			path += ".exe"
		}
		cmd := exec.Command(cli, "build", "main.joss", "-o", path, "--native")
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build failed: %v %s", err, out)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("media binary=%s bytes=%d sha256=%x", filepath.Base(path), len(data), sha256.Sum256(data))
		bins = append(bins, path)
	}
	for round := -2; round <= 10; round++ {
		slices.Reverse(bins)
		for _, path := range bins {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			cmd := exec.CommandContext(ctx, path)
			cmd.Dir = dir
			cmd.Env = cleanPureTLSEnv("SSL_CERT_FILE=" + filepath.Join(dir, "ca.pem"))
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			cancel()
			if err != nil || stderr.Len() != 0 {
				t.Fatalf("media failed: %v %s", err, stderr.String())
			}
			fields := strings.Fields(string(out))
			if len(fields) != 6 {
				t.Fatalf("unexpected field count %d", len(fields))
			}
			signature, err := base64.StdEncoding.DecodeString(fields[0])
			if err != nil || rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature) != nil {
				t.Fatal("invalid RSA signature")
			}
			for _, v := range fields[1:3] {
				seconds, err := strconv.ParseFloat(v, 64)
				if err != nil || seconds <= 0 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
					t.Fatalf("invalid duration %q", v)
				}
			}
			rss, err := strconv.ParseInt(fields[3], 10, 64)
			if err != nil || rss <= 0 {
				t.Fatal("invalid RSS")
			}
			for _, v := range fields[4:6] {
				ns, err := strconv.ParseInt(v, 10, 64)
				if err != nil || ns <= 0 {
					t.Fatalf("invalid monotonic duration %q", v)
				}
			}
			file := filepath.Join(dir, "download.bin")
			got, err := os.ReadFile(file)
			if err != nil || !bytes.Equal(got, body) {
				t.Fatalf("bad download: %v size=%d", err, len(got))
			}
			if err = os.Remove(file); err != nil {
				t.Fatal(err)
			}
			t.Logf("media round=%d binary=%s rsa_s=%s https_s=%s rss_after=%d rsa_ns=%s https_ns=%s", round, filepath.Base(path), fields[1], fields[2], rss, fields[4], fields[5])
		}
	}
}
