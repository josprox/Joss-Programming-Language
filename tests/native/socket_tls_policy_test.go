package native_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	backend "github.com/jossecurity/joss/pkg/backend/native"
)

func buildPureTLSFallbackProbeSource(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "std", "auth", "tls_pure_session.joss"))
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(body), "\r\n", "\n")
	if !strings.Contains(src, "private static func isNoFallbackError(") {
		t.Fatal("missing isNoFallbackError in std/auth/tls_pure_session.joss")
	}
	if !strings.Contains(src, "public static func dial(") {
		t.Fatal("missing dial in std/auth/tls_pure_session.joss")
	}
	adapted := strings.NewReplacer(
		"private static func isNoFallbackError(", "public static func isNoFallbackError(",
		"JossPureTLSSession", "ProbePureTLSSession",
		"JossTLS13Connection", "ProbeTLS13Connection",
		"JossTLS12Connection", "ProbeTLS12Connection",
		"JossX509Store", "ProbeX509Store",
		"Socket::tcp(", "probe_tcp_connect(",
	).Replace(src)

	return `
public class TLSFallbackTrace {
    public static string $tls13Error = ""
    public static int $tcpDials = 0
    public static int $tls13Attempts = 0
    public static int $tls12Attempts = 0
    public static int $closedSockets = 0
    public static bool $expired = false
}
public class ProbeX509Store {
    public func Init(): void {}
    public static func defaultStore(): ProbeX509Store { return new ProbeX509Store() }
    public func tlsOrigin(string $host, int $port): string { return $host . ":" . strval($port) }
    public static func isTLS12Preferred(string $key): bool { return false }
    public static func markTLS12Preferred(string $key): void {}
}
public class ProbeTLS13Connection {
    public func Init(mixed $sock, string $host, mixed $ignored, ProbeX509Store $store, int $suite, int $port, mixed $cache, bool $offer12): void {
        guard ($offer12) : { throw "dual version offer missing" }
        TLSFallbackTrace::$tls13Attempts = TLSFallbackTrace::$tls13Attempts + 1
        (TLSFallbackTrace::$tls13Error != "") ? {
            throw TLSFallbackTrace::$tls13Error
        }
    }
    public func identity(): JossTLSIdentity? { return null }
    public func write(array<int> $bytes): void {}
    public func readAtMost(int $limit): array<int> { return [] }
    public func readStringAtMost(int $limit): string { return "" }
    public func close(bool $expired = false): void {
        TLSFallbackTrace::$closedSockets = TLSFallbackTrace::$closedSockets + 1
        TLSFallbackTrace::$expired = $expired
    }
    public func negotiated12(): ProbeTLS12Connection? { return null }
}
public class ProbeTLS12Connection {
    public func Init(mixed $sock, string $host, mixed $ignored, bool $flag, ProbeX509Store $store, int $port, mixed $cache, bool $fallback): void {
        guard ($fallback) : { throw "fallback SCSV missing" }
        TLSFallbackTrace::$tls12Attempts = TLSFallbackTrace::$tls12Attempts + 1
    }
    public func identity(): JossTLSIdentity? { return null }
    public func write(array<int> $bytes): void {}
    public func readAtMost(int $limit): array<int> { return [] }
    public func readStringAtMost(int $limit): string { return "" }
    public func close(bool $expired = false): void {
        TLSFallbackTrace::$closedSockets = TLSFallbackTrace::$closedSockets + 1
        TLSFallbackTrace::$expired = $expired
    }
}
private func probe_tcp_connect(string $host, string $port): mixed {
    TLSFallbackTrace::$tcpDials = TLSFallbackTrace::$tcpDials + 1
    return TLSFallbackTrace::$tcpDials
}
` + adapted + `
private func checkBlocked(string $err): bool {
    TLSFallbackTrace::$tls13Error = $err
    TLSFallbackTrace::$tcpDials = 0
    TLSFallbackTrace::$tls13Attempts = 0
    TLSFallbackTrace::$tls12Attempts = 0
    bool $classified = ProbePureTLSSession::isNoFallbackError($err)
    bool $threwSame = false
    try {
        ProbePureTLSSession $s = ProbePureTLSSession::dial("example.com", 443, null)
    } catch ($caught) {
        $threwSame = (strval($caught) == $err)
    }
    return $classified && $threwSame && TLSFallbackTrace::$tcpDials == 1 && TLSFallbackTrace::$tls13Attempts == 1 && TLSFallbackTrace::$tls12Attempts == 0
}
private func checkAllowed(string $err): bool {
    TLSFallbackTrace::$tls13Error = $err
    TLSFallbackTrace::$tcpDials = 0
    TLSFallbackTrace::$tls13Attempts = 0
    TLSFallbackTrace::$tls12Attempts = 0
    bool $classified = ProbePureTLSSession::isNoFallbackError($err)
    ProbePureTLSSession $s = ProbePureTLSSession::dial("example.com", 443, null)
    int $before = TLSFallbackTrace::$closedSockets
    $s->close(true)
    $s->close()
    guard (TLSFallbackTrace::$expired && TLSFallbackTrace::$closedSockets == $before + 1) : { throw "TLS 1.2 expiry" }
    return (!$classified) && $s != null && TLSFallbackTrace::$tcpDials == 2 && TLSFallbackTrace::$tls13Attempts == 1 && TLSFallbackTrace::$tls12Attempts == 1
}

// TLS 1.3 success must not fall back to TLS 1.2.
TLSFallbackTrace::$tls13Error = ""
TLSFallbackTrace::$tcpDials = 0
TLSFallbackTrace::$tls13Attempts = 0
TLSFallbackTrace::$tls12Attempts = 0
ProbePureTLSSession $direct = ProbePureTLSSession::dial("example.com", 443, null)
print($direct != null && TLSFallbackTrace::$tcpDials == 1 && TLSFallbackTrace::$tls13Attempts == 1 && TLSFallbackTrace::$tls12Attempts == 0)

$direct->close()
$direct->close(true)
print(TLSFallbackTrace::$closedSockets == 1 && !TLSFallbackTrace::$expired)

// Cancellation and every X.509/certificate/hostname/trust failure must block fallback.
print(checkBlocked("ExecutionCancelled: task cancelled"))
print(checkBlocked("Task cancelled while handshaking"))
print(checkBlocked("X.509 server certificate chain is empty"))
print(checkBlocked("Certificate verification failed"))
print(checkBlocked("Missing SAN entry for host"))
print(checkBlocked("Peer leaf cert EXPIRED"))
print(checkBlocked("Cert is not yet valid"))
print(checkBlocked("No trusted anchor verified chain"))
print(checkBlocked("Untrusted root authority"))
print(checkBlocked("Invalid SIGNATURE on certificate"))
print(checkBlocked("Hostname mismatch"))
print(checkBlocked("Issuer does not match"))
print(checkBlocked("BASICCONSTRAINTS violation"))
print(checkBlocked("KeyUsage missing digitalSignature"))
print(checkBlocked("Invalid TLS server reference name: bad"))

print(checkBlocked("TLS PSK negotiation failed"))
print(checkBlocked("TLS Finished verification failed"))
print(checkBlocked("TLS record authentication failed"))
print(checkBlocked("invalid binder"))
print(checkBlocked("unknown TLS failure"))
print(checkAllowed("TLS peer rejected ClientHello with alert 70"))

// Protocol/version errors may safely fall back from TLS 1.3 to TLS 1.2.
print(checkAllowed("TLS 1.3 not supported by server"))
print(checkAllowed("protocol_version alert received"))
print(checkAllowed("ServerHello legacy version mismatch"))
print(checkAllowed("unexpected handshake message"))
print(checkAllowed("EOF during ServerHello"))
`
}

func TestNativeSocketTLSPolicy(t *testing.T) {
	source := buildPureTLSFallbackProbeSource(t)
	out, stderr := compileAndRunNativeMemoryProbe(t, "<std/auth/tls_pure_session.joss>", source)
	want := strings.TrimSpace(strings.Repeat("true ", 28))
	if strings.Join(strings.Fields(out), " ") != want || stderr != "" {
		t.Fatalf("pure TLS fallback policy stdout=%q stderr=%q (want %q)", out, stderr, want)
	}
}

func TestNativeSocketTLSWindowsPolicy(t *testing.T) {
	for _, legacy := range []string{"socket_tls.joss", "socket_tls.posix.joss", "socket_tls.windows.joss"} {
		path := filepath.Join("..", "..", "std", "net", legacy)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("legacy OpenSSL socket file %s must be physically absent (err=%v)", path, err)
		}
	}
	for _, file := range []string{
		filepath.Join("..", "..", "std", "net", "socket_tls_pure.joss"),
		filepath.Join("..", "..", "std", "auth", "tls_pure_session.joss"),
	} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		lower := strings.ToLower(text)
		for _, forbidden := range []string{`extern "win64"`, `extern "c"`, "ws2_32", "kernel32", "crypt32", "libssl", "libcrypto"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("%s must remain pure Joss without %q", file, forbidden)
			}
		}
	}

	source := buildPureTLSFallbackProbeSource(t)
	for _, target := range []backend.Target{
		{OS: "windows", Arch: "amd64"},
		{OS: "windows", Arch: "arm64"},
		{OS: "linux", Arch: "amd64"},
		{OS: "linux", Arch: "arm64"},
		{OS: "darwin", Arch: "amd64"},
		{OS: "darwin", Arch: "arm64"},
		{OS: "android", Arch: "arm64"},
	} {
		_ = lowerTestProgram(t, source, "<std/auth/tls_pure_session.joss>", target, true)
	}
}
