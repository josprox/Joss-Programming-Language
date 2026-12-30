package native_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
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

// The server reports resumption on a fresh TCP socket. Replacing the trust
// store with an independent store containing identical roots must force a
// full handshake even when the client still has the previous ticket.
func runTLSResumeClient(t *testing.T, fix pureTLSFixture, port, suite int, combined bool) {
	t.Helper()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, fix.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	ctor := fmt.Sprintf(`JossTLS13Connection $tls = new JossTLS13Connection($socket, "localhost", null, $store, %d, $port, $cache)`, suite)
	if suite == 0 {
		ctor = `JossTLS12Connection $tls = new JossTLS12Connection($socket, "localhost", null, false, $store, $port, $cache)`
	}
	connect := `mixed $socket = __joss_tcp_connect("127.0.0.1", $port)` + "\n    " + ctor
	write := `$tls->write([42])`
	read := `array<int> $answer = $tls->read(2)`
	if combined {
		connect = `JossPureTLSSession $tls = JossPureTLSSession::dial("127.0.0.1", $port, $store, $cache)`
		write = `$tls->writeBytes([42])`
		read = `array<int> $answer = $tls->readAvailableBytes(2)
    guard (count($tls->readAvailableBytes(1)) == 0) : { throw "missing close_notify" }`
	}
	source := fmt.Sprintf(`
int $port = %d
JossTLSResumeCache $cache = new JossTLSResumeCache()
JossX509Store $store = JossX509Store::defaultStore()
int $index = 0
while ($index < 3) {
    ($index == 2) ? {
        $store = new JossX509Store()
        $store->loadSystemBundle()
    }
    %s
    %s
    // Consume the server close_notify after its one-byte reply. Closing
    // with an unread alert can reset TCP before the peer completes shutdown.
    %s
    $tls->close()
    int $expected = ($index == 1) ? 1 : 0
    guard (count($answer) == 1 && $answer[0] == $expected) : {
        throw "Unexpected TLS resumption at connection " . strval($index)
    }
    $index++
}
print("TLS_RESUME_OK")
`, port, connect, write, read)
	if runtime.GOOS == "linux" {
		source = strings.ReplaceAll(source, "__joss_tcp_connect(", "JossLinuxTCP::connectAddress(")
	}
	runTLSProbe(t, dir, ca, source, "TLS_RESUME_OK")
}

func runTLSProbe(t *testing.T, dir, ca, source, wantLine string) {
	t.Helper()
	src := filepath.Join(dir, "resume.joss")
	if err := os.WriteFile(src, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	bin, out, err := wbBuildWithCLI(t, dir, src, "tls_resume", "native")
	if err != nil {
		t.Fatalf("build resume: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	jit := exec.CommandContext(ctx, wbBuildJossCLI(t), "run", src)
	aot := exec.CommandContext(ctx, bin)
	var want []byte
	for _, cmd := range []*exec.Cmd{jit, aot} {
		cmd.Dir = dir
		cmd.Env = cleanPureTLSEnv("SSL_CERT_FILE=" + ca)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		got, err := cmd.Output()
		if err != nil || stderr.Len() != 0 || strings.TrimSpace(string(got)) != wantLine || (want != nil && !bytes.Equal(want, got)) {
			t.Fatalf("%s: %v, stdout %q stderr %q", cmd.Path, err, got, stderr.String())
		}
		want = got
	}
}

func TestNativeTLSPureHTTPSResume13(t *testing.T) {
	for _, suite := range []uint16{tls.TLS_CHACHA20_POLY1305_SHA256, tls.TLS_AES_256_GCM_SHA384} {
		t.Run(tls.CipherSuiteName(suite), func(t *testing.T) {
			checkTLS13Resumption(t, suite, false)
		})
	}
}

// Six accepted sockets for six JIT/AOT requests. Any additional dial or
// protocol retry fails the server-side sequence and the client assertion.
func TestNativeTLSUnifiedHello(t *testing.T) {
	checkTLS13Resumption(t, 0, true)
}

func checkTLS13Resumption(t *testing.T, suite uint16, combined bool) {
	t.Helper()
	fix := newRSAFixture(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := &tls.Config{Certificates: []tls.Certificate{fix.tlsCert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}
	if combined {
		cfg.MinVersion = tls.VersionTLS12
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if !slices.Equal(hello.SupportedVersions, []uint16{tls.VersionTLS13, tls.VersionTLS12}) || !slices.Contains(hello.CipherSuites, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) {
				return nil, fmt.Errorf("incomplete dual version ClientHello: versions %x, suites %x", hello.SupportedVersions, hello.CipherSuites)
			}
			return nil, nil
		}
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 6; i++ {
			raw, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			peer := tls.Server(raw, cfg)
			_ = peer.SetDeadline(time.Now().Add(25 * time.Second))
			var b [1]byte
			_, err = io.ReadFull(peer, b[:])
			state := peer.ConnectionState()
			if err == nil && (b[0] != 42 || state.Version != tls.VersionTLS13 || (!combined && state.CipherSuite != suite) || state.DidResume != (i%3 == 1)) {
				err = fmt.Errorf("connection %d request %d cipher %x resumed %t", i, b[0], state.CipherSuite, state.DidResume)
			}
			if err == nil {
				b[0] = 0
				if state.DidResume {
					b[0] = 1
				}
				_, err = peer.Write(b[:])
			}
			_ = peer.Close()
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	runTLSResumeClient(t, fix, ln.Addr().(*net.TCPAddr).Port, int(suite), combined)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestNativeTLS13HRRP256AndResume(t *testing.T) {
	for _, suite := range []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384} {
		t.Run(tls.CipherSuiteName(suite), func(t *testing.T) {
			testTLS13HRRP256AndResume(t, suite)
		})
	}
}

func testTLS13HRRP256AndResume(t *testing.T, suite uint16) {
	fix := newRSAFixture(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := &tls.Config{Certificates: []tls.Certificate{fix.tlsCert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP256}}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 4; i++ {
			raw, e := ln.Accept()
			if e != nil {
				done <- e
				return
			}
			peer := tls.Server(raw, cfg)
			_ = peer.SetDeadline(time.Now().Add(30 * time.Second))
			var b [1]byte
			_, e = io.ReadFull(peer, b[:])
			state := peer.ConnectionState()
			if e == nil && (b[0] != 42 || state.Version != tls.VersionTLS13 || state.CipherSuite != suite || state.DidResume != (i%2 == 1)) {
				e = fmt.Errorf("HRR connection %d request %d resumed %t", i, b[0], state.DidResume)
			}
			if e == nil {
				_, e = peer.Write([]byte{b[0]})
			}
			_ = peer.Close()
			if e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, fix.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	src := fmt.Sprintf(`
JossTLSResumeCache $cache = new JossTLSResumeCache()
JossX509Store $store = JossX509Store::defaultStore()
int $port = %d
int $n = 0
while ($n < 2) {
    mixed $socket = __joss_tcp_connect("127.0.0.1", $port)
    JossTLS13Connection $tls = new JossTLS13Connection($socket, "localhost", null, $store, %d, $port, $cache)
    $tls->write([42])
    array<int> $reply = $tls->read(1)
    guard (count($reply) == 1 && $reply[0] == 42) : { throw "HRR response mismatch" }
    $tls->close()
    $n++
}
print("TLS_HRR_RESUME_OK")
`, ln.Addr().(*net.TCPAddr).Port, suite)
	if runtime.GOOS == "linux" {
		src = strings.ReplaceAll(src, "__joss_tcp_connect(", "JossLinuxTCP::connectAddress(")
	}
	runTLSProbe(t, dir, ca, src, "TLS_HRR_RESUME_OK")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Go servers only resume TLS 1.2 with RFC 5077 tickets. This isolated local
// server disables tickets to exercise stateful RFC 5246 session IDs instead.
func TestNativeTLSPureHTTPSResume12(t *testing.T) {
	names := []string{"python3", "python"}
	if runtime.GOOS == "windows" {
		names = []string{"python", "python3"}
	}
	var py string
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			py = path
			break
		}
	}
	if py == "" {
		t.Skip("stateful TLS 1.2 test server requires Python 3 with ssl")
	}
	fix := newRSAFixture(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	dir := t.TempDir()
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fix.tlsCert.Certificate[0]})
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), cert, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), mustEncodeKeyPEM(t, fix.tlsCert.PrivateKey.(crypto.Signer)), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, py, "-I", "-u", "-c", `
import socket, ssl
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
ctx.options |= ssl.OP_NO_TICKET
ctx.set_ciphers('ECDHE-RSA-AES128-GCM-SHA256')
ctx.load_cert_chain('cert.pem', 'key.pem')
with socket.socket() as server:
    server.bind(('127.0.0.1', 0))
    server.listen()
    print(server.getsockname()[1])
    for i in range(12):
        raw, _ = server.accept()
        raw.settimeout(25)
        with ctx.wrap_socket(raw, server_side=True) as s:
            if s.recv(1) != bytes([42]):
                raise RuntimeError("missing request")
            s.sendall(bytes([int(s.session_reused)]))
            if s.session_reused != (i % 3 == 1):
                raise RuntimeError("unexpected resumption at connection " + str(i))
            s.unwrap().close()
`)
	cmd.Dir = dir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if t.Failed() {
			cancel()
		}
		if err := cmd.Wait(); err != nil {
			t.Errorf("stateful server: %v\n%s", err, stderr.String())
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	runTLSResumeClient(t, fix, port, 0, false)
	runTLSResumeClient(t, fix, port, 0, true)
}

// Handcraft only the first server flight. None of these malformed responses
// may reach certificate processing, retry a second socket, or accept records.
func TestNativeTLSUnifiedHelloRejection(t *testing.T) {
	fix := newRSAFixture(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, fix.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := ln.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 6; i++ {
			raw, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
			var header [5]byte
			if _, err = io.ReadFull(raw, header[:]); err == nil {
				_, err = io.CopyN(io.Discard, raw, int64(binary.BigEndian.Uint16(header[3:])))
			}
			if err == nil {
				random := make([]byte, 32)
				extensions := []byte{0, 23, 0, 0, 255, 1, 0, 1, 0}
				if i%3 < 2 {
					copy(random[24:], "DOWNGRD")
					random[31] = byte(i % 3)
				} else {
					extensions = append(extensions, 0, 43, 0, 2, 3, 4)
				}
				body := append([]byte{3, 3}, random...)
				body = append(body, 0, 192, 47, 0, 0, byte(len(extensions)))
				body = append(body, extensions...)
				frame := append([]byte{22, 3, 3, 0, byte(len(body) + 4), 2, 0, 0, byte(len(body))}, body...)
				_, err = raw.Write(frame)
			}
			_ = raw.Close()
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	src := fmt.Sprintf(`
JossX509Store $trust = JossX509Store::defaultStore()
foreach (["Rejected TLS downgrade marker", "Rejected TLS downgrade marker", "Unexpected TLS 1.2 ServerHello extension"] as $expected) {
    string $reason = ""
    try {
        JossPureTLSSession $tls = JossPureTLSSession::dial("127.0.0.1", %d, $trust)
        $tls->close()
    } catch ($error) {
        $reason = strval($error)
    }
    guard ($reason == $expected) : { throw "Unexpected negotiation outcome " . $reason }
}

print("REJECT_OK")
`, ln.Addr().(*net.TCPAddr).Port)
	runTLSProbe(t, dir, ca, src, "REJECT_OK")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func readRetryClientHello(c net.Conn) ([]byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	if header[0] != 22 || len(body) < 39 || body[0] != 1 || int(body[38])+39 > len(body) {
		return nil, fmt.Errorf("invalid ClientHello")
	}
	return body, nil
}

func serveCookieRetry(c net.Conn, repeat bool) error {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	first, err := readRetryClientHello(c)
	if err != nil {
		return err
	}
	body := []byte{3, 3, 207, 33, 173, 116, 229, 154, 97, 17, 190, 29, 140, 2, 30, 101, 184, 145, 194, 162, 17, 22, 122, 187, 140, 94, 7, 158, 9, 226, 200, 168, 51, 156}
	body = append(body, first[38:39+int(first[38])]...)
	cookie := []byte{0, 44, 0, 4, 0, 2, 42, 43}
	body = append(body, 19, 1, 0, 0, 14, 0, 43, 0, 2, 3, 4)
	body = append(body, cookie...)
	hrr := append([]byte{22, 3, 3, 0, byte(len(body) + 4), 2, 0, 0, byte(len(body))}, body...)
	if _, err = c.Write(hrr); err != nil {
		return err
	}
	second, err := readRetryClientHello(c)
	if err != nil {
		return err
	}
	// Only the lengths and the appended cookie may change, including for X25519.
	offset := 39 + int(first[38])
	if len(first) < offset+2 {
		return fmt.Errorf("missing cipher suites")
	}
	offset += 2 + int(binary.BigEndian.Uint16(first[offset:]))
	if len(first) <= offset {
		return fmt.Errorf("missing compression methods")
	}
	offset += 1 + int(first[offset])
	if len(first) < offset+2 {
		return fmt.Errorf("missing extensions")
	}
	want := append(first, cookie...)
	binary.BigEndian.PutUint16(want[2:], uint16(len(want)-4))
	binary.BigEndian.PutUint16(want[offset:], uint16(len(want)-offset-2))
	if !bytes.Equal(second, want) {
		return fmt.Errorf("cookie-only retry changed ClientHello parameters")
	}
	response := []byte{21, 3, 3, 0, 2, 2, 70}
	if repeat {
		response = hrr
	}
	_, err = c.Write(response)
	return err
}

func TestNativeTLS13HRRNoFallback(t *testing.T) {
	fix := newRSAFixture(t, 2048, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, fix.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			c, err := ln.Accept()
			if err != nil {
				if i != 4 {
					done <- fmt.Errorf("got %d sockets, expected four (two per execution)", i)
					return
				}
				done <- nil
				return
			}
			if err := serveCookieRetry(c, i%2 == 1); err != nil {
				ln.Close()
				done <- fmt.Errorf("socket %d: %w", i+1, err)
				return
			}
		}
	}()
	defer func() {
		ln.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	src := fmt.Sprintf(`
JossX509Store $trust = JossX509Store::defaultStore()
foreach (["TLS peer rejected second ClientHello with alert 70", "TLS peer sent a second HelloRetryRequest"] as $expected) {
    string $reason = ""
    try {
        JossPureTLSSession $tls = JossPureTLSSession::dial("127.0.0.1", %d, $trust)
        $tls->close()
    } catch ($error) {
        $reason = strval($error)
    }
    guard ($reason == $expected) : { throw "Unexpected retry outcome " . $reason }
}
print("HRR_REJECT_OK")
`, ln.Addr().(*net.TCPAddr).Port)
	runTLSProbe(t, dir, ca, src, "HRR_REJECT_OK")
}
