package native_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeTLSPureZeroOpenSSLSoak(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA-2048 key: %v", err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer listener.Close()

	tlsCfg := &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		CurvePreferences: []tls.CurveID{tls.X25519},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
			server := tls.Server(conn, tlsCfg)
			_ = server.Handshake()
			_ = server.Close()
		}
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	const fixture = `
int $rssBefore = Memory::rss()
int $iter = 0
while ($iter < 8) {
    array<int> $scalar = []
    array<int> $random = []
    array<int> $session = []
    int $i = 0
    while ($i < 32) {
        $scalar[] = ($i + $iter + 1) %% 256
        $random[] = ($i + $iter + 33) %% 256
        $session[] = ($i + $iter + 65) %% 256
        $i++
    }
    mixed $socket = __joss_tcp_connect("127.0.0.1", %d)
    JossTLS13Socket $io = new JossTLS13Socket($socket)
    JossBytes $client = JossTLS13Hello::client("localhost", $random, $session, JossX25519::publicKey($scalar))
    $io->writeClientHello($client)
    JossBytes $server = $io->readServerHello()
    JossTLS13ServerHello $hello = JossTLS13Hello::serverHello($server, $session, false)
    array<int> $peer = $hello->key
    array<int> $shared = JossX25519::sharedSecret($scalar, $peer)
    array<int> $transcript = $client->data
    foreach ($server->data as $byte) {
        $transcript[] = $byte
    }
    JossTLS13KeySchedule $schedule = new JossTLS13KeySchedule($shared, $hello->cipher)
    JossTLS13TrafficSecrets $secrets = $schedule->handshakeTraffic($schedule->transcriptHash($transcript))
    JossTLS13RecordCipher $cipher = new JossTLS13RecordCipher($secrets->server, $hello->cipher)
    JossTLS13Plaintext $flight = $io->readHandshake($cipher)
    guard (count($flight->content) >= 4 && $flight->content[0] == 8) : {
        throw "Expected TLS EncryptedExtensions from the server"
    }
    __joss_tcp_close($socket)

    JossTLS13RecordCipher $writer = new JossTLS13RecordCipher($secrets->client, $hello->cipher)
    JossTLS13RecordCipher $reader = new JossTLS13RecordCipher($secrets->client, $hello->cipher)
    array<int> $sealed = $writer->seal(23, [1, 2, 3, 4])
    JossTLS13Plaintext $opened = $reader->open($sealed)
    guard ($opened->type == 23 && count($opened->content) == 4 && $opened->content[0] == 1 && $opened->content[3] == 4) : {
        throw "TLS 1.3 record round-trip mismatch"
    }
    $iter++
}
bool $ok = __joss_memory_check_integrity()
int $rssAfter = Memory::rss()
print("TLS_PURE_SOAK_OK")
print($ok ? "true" : "false")
print($rssAfter - $rssBefore)
`

	dir := t.TempDir()
	srcPath := filepath.Join(dir, "tls_pure_soak.joss")
	source := fmt.Sprintf(fixture, port)
	if err := os.WriteFile(srcPath, []byte(source), 0600); err != nil {
		t.Fatalf("write joss source: %v", err)
	}

	bin, buildOut, err := wbBuildWithCLI(t, dir, srcPath, "tls_pure_soak", "native")
	if err != nil {
		t.Fatalf("joss build tls_pure_soak failed: %v\n%s", err, buildOut)
	}

	gotAOT, exitCode, err := wbRunBinary(t, bin, dir, nil)
	if err != nil || exitCode != 0 {
		t.Fatalf("AOT tls_pure_soak failed: exit %d (%v)\n%s", exitCode, err, gotAOT)
	}

	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(gotAOT, "\r\n", "\n")), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 output lines, got %d:\n%q", len(lines), gotAOT)
	}
	if lines[0] != "TLS_PURE_SOAK_OK" {
		t.Fatalf("expected TLS_PURE_SOAK_OK, got %q", lines[0])
	}
	if lines[1] != "true" {
		t.Fatalf("__joss_memory_check_integrity() returned %q, want \"true\"", lines[1])
	}
	rssDelta, err := strconv.ParseInt(strings.TrimSpace(lines[2]), 10, 64)
	if err != nil {
		t.Fatalf("parse RSS delta %q: %v", lines[2], err)
	}
	const maxRSSDeltaBytes = 64 * 1024 * 1024
	if rssDelta > maxRSSDeltaBytes {
		t.Fatalf("RSS delta too large: %d bytes (limit %d bytes)", rssDelta, maxRSSDeltaBytes)
	}
}
