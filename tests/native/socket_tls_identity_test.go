package native_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNativeSocketTLSIdentityAndClose(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("native TLS identity probe requires Linux or Windows")
	}
	certPEM, keyPEM := localhostCertificate(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "localhost-ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}

	const source = `
string $port = env("PORT", "0")
print("BEGIN")
var $connect = async { return Socket::tls("localhost", $port) }
var $good = await($connect)
($good == null) ? {
	print("NO_TLS")
} : {
	print($good->send("PING") == 4)
	var $reply = async { return $good->receive(4) }
 print(await($reply) === "PONG")
	$good->close()
	$good->close()
	var $bad = Socket::tls("127.0.0.1", $port)
	print($bad == null)
	($bad != null) ? { $bad->close() }
	print("DONE")
}
`
	exe := buildNativeTestServerExe(t, source, "socket_tls_identity")
	sourcePath := filepath.Join(t.TempDir(), "socket_tls_identity.joss")
	if err := os.WriteFile(sourcePath, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}

	for _, probe := range []struct {
		name string
		args []string
	}{
		{"JIT", []string{wbBuildJossCLI(t), "run", sourcePath}},
		{"AOT", []string{exe}},
	} {
		t.Run(probe.name, func(t *testing.T) {
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			serverDone := make(chan tlsProbeResult, 1)
			go serveTLSIdentityProbe(listener, cert, serverDone)

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, probe.args[0], probe.args[1:]...)
			cmd.Dir = t.TempDir()
			cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+caPath, fmt.Sprintf("PORT=%d", port))
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()

			scanner := bufio.NewScanner(stdout)
			if !scanner.Scan() || scanner.Text() != "BEGIN" {
				t.Fatalf("TLS probe did not start: %q (%v)\n%s", scanner.Text(), scanner.Err(), stderr.String())
			}
			if !scanner.Scan() {
				t.Fatalf("TLS probe ended before handshake: %v\n%s", scanner.Err(), stderr.String())
			}
			first := scanner.Text()
			result := <-serverDone
			if first == "NO_TLS" && errors.Is(result.firstErr, io.EOF) && os.Getenv("JOSS_TEST_REQUIRE_TLS") != "1" {
				t.Logf("native TLS library unavailable: server saw no ClientHello (%v); output=%q", result.firstErr, first)
				t.Skip("native TLS library unavailable")
			}
			if first != "true" {
				t.Fatalf("TLS handshake/send failed with native library present: %q\nserver=%v\nstderr=%s", first, result, stderr.String())
			}
			for _, want := range []string{"true", "true", "DONE"} {
				if !scanner.Scan() || scanner.Text() != want {
					t.Fatalf("expected %q, got %q (%v)\nserver=%v\nstderr=%s", want, scanner.Text(), scanner.Err(), result, stderr.String())
				}
			}
			if result.firstErr != nil || result.ping != "PING" {
				t.Fatalf("TLS server did not receive PING: err=%v payload=%q", result.firstErr, result.ping)
			}
			if result.secondErr == nil || !result.secondAccepted {
				t.Fatalf("expected a second connection with a rejected certificate, got %+v", result)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("%s TLS probe exited: %v\n%s", probe.name, err, stderr.String())
			}
		})
	}
}

type tlsProbeResult struct {
	firstErr       error
	secondErr      error
	secondAccepted bool
	ping           string
}

func serveTLSIdentityProbe(listener *net.TCPListener, cert tls.Certificate, done chan<- tlsProbeResult) {
	defer listener.Close()
	result := tlsProbeResult{}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	listener.SetDeadline(time.Now().Add(8 * time.Second))
	conn, err := listener.AcceptTCP()
	if err != nil {
		result.firstErr = err
		done <- result
		return
	}
	server := tls.Server(conn, config)
	server.SetDeadline(time.Now().Add(5 * time.Second))
	if err := server.Handshake(); err != nil {
		result.firstErr = err
		server.Close()
		done <- result
		return
	}
	ping := make([]byte, 4)
	if _, err := io.ReadFull(server, ping); err != nil {
		result.firstErr = err
	} else {
		result.ping = string(ping)
		_, result.firstErr = server.Write([]byte("PONG"))
	}
	server.Close()
	if result.firstErr != nil {
		done <- result
		return
	}
	conn, err = listener.AcceptTCP()
	if err != nil {
		result.secondErr = err
		done <- result
		return
	}
	result.secondAccepted = true
	server = tls.Server(conn, config)
	server.SetDeadline(time.Now().Add(5 * time.Second))
	result.secondErr = server.Handshake()
	server.Close()
	done <- result
}

func localhostCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// Keep the child alive after cancellation. EOF must come from the Joss
// cleanup path, not from the operating system closing sockets at exit.
const cancelTLSHandshakeSource = `
var $task = async { return Socket::tls("localhost", env("PORT", "9000")) }
int $tries = 0
while (!file_exists("hello") && $tries < 5000) {
    usleep(1000)
    $tries++
}
guard (file_exists("hello")) : { throw "missing ClientHello" }
cancel($task)
try {
    await($task)
    throw "TLS handshake completed"
} catch ($failure) {
    print(strval($failure) === "ExecutionCancelled: task cancelled")
}
print(Memory::gcStats()["parked_threads"] == 0)
while (!file_exists("closed")) { usleep(1000) }
`

func TestNative_CancelBlockedTLSHandshake(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("requires interruptible socket waits")
	}
	exe := buildNativeTestServerExe(t, cancelTLSHandshakeSource, "tls_cancel_handshake")
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), fmt.Sprintf("PORT=%d", ln.Addr().(*net.TCPAddr).Port))
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	if err := ln.SetDeadline(time.Now().Add(7 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(6 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var header [5]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		if errors.Is(err, io.EOF) && os.Getenv("JOSS_TEST_REQUIRE_TLS") != "1" {
			t.Skip("no TLS ClientHello from host")
		}
		t.Fatal(err)
	}
	if header[0] != 22 {
		t.Fatalf("expected handshake record, got %x", header)
	}
	payload := make([]byte, int(header[3])*256+int(header[4]))
	if _, err := io.ReadFull(conn, payload); err != nil || len(payload) == 0 || payload[0] != 1 {
		t.Fatalf("expected ClientHello: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cmd.Dir, "hello"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(header[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF before process exit, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(cmd.Dir, "closed"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil || strings.Join(strings.Fields(output.String()), " ") != "true true" {
		t.Fatalf("cancel handshake: %v, %q", err, output.String())
	}
}

// Regression guard for the production Linux ARM64 OpenSSL 3 RSS leak
// (+580 KB - +1604 KB per outbound HTTPS call when dlopen/dlclose and
// SSL_CTX_new/SSL_CTX_set_default_verify_paths ran per socket).
func TestNativeTLSRepeatedHandshakeBoundedRSS(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		t.Skip("native TLS repeated handshake probe requires Linux, Windows, or macOS")
	}
	certPEM, keyPEM := localhostCertificate(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "localhost-ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	// On Windows, getaddrinfo("localhost") returns ::1 before 127.0.0.1, causing
	// a ~1s TCP connect delay per dial if nothing listens on [::1]:port.
	// Bind [::1]:port as well when available so localhost dials connect immediately.
	var listener6 net.Listener
	if ln6, err6 := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port)); err6 == nil {
		listener6 = ln6
		defer listener6.Close()
	}

	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	serveLoop := func(ln net.Listener) {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				srv := tls.Server(c, tlsConfig)
				_ = srv.SetDeadline(time.Now().Add(10 * time.Second))
				if err := srv.Handshake(); err != nil {
					return
				}
				var ping [4]byte
				if _, err := io.ReadFull(srv, ping[:]); err == nil && string(ping[:]) == "PING" {
					_, _ = srv.Write([]byte("PONG"))
				}
				_ = srv.Close()
			}(conn)
		}
	}
	go serveLoop(listener)
	if listener6 != nil {
		go serveLoop(listener6)
	}

	const source = `
string $port = env("PORT", "0")
private func roundtrip(string $port): bool {
    var $sock = Socket::tls("localhost", $port)
    ($sock == null) ? { return false }
    int $sent = $sock->send("PING")
    string $reply = $sock->receive(4)
    $sock->close()
    return $sent == 4 && $reply === "PONG"
}
guard (roundtrip($port)) : {
    print("NO_TLS")
    return
}
int $w = 0
while ($w < 4) {
    guard (roundtrip($port)) : { throw "warmup TLS handshake failed" }
    $w = $w + 1
}
Memory::gcCollect()
int $rssBefore = Memory::rss()
int $i = 0
while ($i < 24) {
    guard (roundtrip($port)) : { throw "sequential TLS handshake failed" }
    $i = $i + 1
}
var $t1 = async { return roundtrip($port) }
var $t2 = async { return roundtrip($port) }
var $t3 = async { return roundtrip($port) }
var $t4 = async { return roundtrip($port) }
var $t5 = async { return roundtrip($port) }
var $t6 = async { return roundtrip($port) }
guard (await($t1) && await($t2) && await($t3) && await($t4) && await($t5) && await($t6)) : {
    throw "concurrent TLS handshake failed"
}
Memory::gcCollect()
int $rssAfter = Memory::rss()
print("OK " . strval($rssBefore) . " " . strval($rssAfter))
`
	exe := buildNativeTestServerExe(t, source, "tls_repeated_rss")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+caPath, fmt.Sprintf("PORT=%d", port))
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if text == "NO_TLS" && os.Getenv("JOSS_TEST_REQUIRE_TLS") != "1" {
		t.Skip("native TLS library unavailable on host")
	}
	if err != nil {
		t.Fatalf("TLS repeated handshake probe failed: %v\noutput=%s", err, text)
	}
	fields := strings.Fields(text)
	if len(fields) != 3 || fields[0] != "OK" {
		t.Fatalf("unexpected output: %q", text)
	}
	var rssBefore, rssAfter int64
	if _, err := fmt.Sscanf(fields[1]+" "+fields[2], "%d %d", &rssBefore, &rssAfter); err != nil {
		t.Fatalf("failed to parse RSS values from %q: %v", text, err)
	}
	delta := rssAfter - rssBefore
	t.Logf("%s/%s 30 TLS handshakes (24 seq + 6 concurrent): rssBefore=%d rssAfter=%d delta=%d bytes (%.1f KB/conn)",
		runtime.GOOS, runtime.GOARCH, rssBefore, rssAfter, delta, float64(delta)/30.0/1024.0)
	// Before the fix, 30 outbound TLS connections leaked 18 MB - 48 MB linearly
	// on Linux ARM64 OpenSSL 3. With cached handle + shared SSL_CTX*, growth
	// across 30 post-warmup connections must stay strictly bounded (< 8 MB).
	const maxAllowedDelta = 8 * 1024 * 1024
	if delta > maxAllowedDelta {
		t.Fatalf("TLS repeated handshake RSS leak detected: delta=%d bytes (> %d bytes across 30 connections)", delta, maxAllowedDelta)
	}
}
