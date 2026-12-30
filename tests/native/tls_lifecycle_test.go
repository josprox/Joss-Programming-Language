package native_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/elf"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	backend "github.com/jossecurity/joss/pkg/backend/native"
	"github.com/jossecurity/joss/pkg/ir"
)

func TestNativeHTTPCollectionLowering(t *testing.T) {
	// The client reaches the registry indirectly, without a user Socket::tls call.
	program := lowerTestProgram(t, `print(Http::request("GET", "https://localhost/")["status"])`, "http_collection_owner", backend.HostTarget(), true)
	var found bool
	for name, fn := range program.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				switch op := inst.(type) {
				case *ir.CallBuiltinInst:
					if op.BuiltinID == "map_delete" {
						t.Fatalf("map_delete reached native selection as a builtin in %s", name)
					}
				case *ir.MapDeleteInst:
					if strings.HasSuffix(name, "JossPureTLSRegistry_take") {
						found = true
					}
				}
			}
		}
	}
	if !found {
		t.Fatal("missing canonical deletion from TLS registry")
	}
}

func extractJossFunc(t *testing.T, src, startMarker, label string) string {
	t.Helper()
	_, tail, ok := strings.Cut(src, startMarker)
	if !ok {
		t.Fatalf("missing %s", label)
	}
	body, _, ok := strings.Cut(tail, "\n}")
	if !ok {
		t.Fatalf("unterminated %s", label)
	}
	return startMarker + body + "\n}\n"
}

// Exercise the production pure-Joss Socket::tls / JossPureTLSRegistry lifecycle:
// hook initialization, register, send/receive hook dispatch, idempotent
// double-close clearing $pureTlsId and removing from the session map, fallback
// plain close when a session ID is absent, cancellation normalization, and
// non-cancel dial errors returning null.
func TestSocketTLSLifecycleTrace(t *testing.T) {
	tlsPureBytes, err := os.ReadFile(filepath.Join("..", "..", "std", "net", "socket_tls_pure.joss"))
	if err != nil {
		t.Fatal(err)
	}
	sockNativeBytes, err := os.ReadFile(filepath.Join("..", "..", "std", "net", "socket_native.joss"))
	if err != nil {
		t.Fatal(err)
	}
	tlsPureSrc := strings.ReplaceAll(string(tlsPureBytes), "\r\n", "\n")
	sockNativeSrc := strings.ReplaceAll(string(sockNativeBytes), "\r\n", "\n")

	var source strings.Builder
	source.WriteString(`
public class ProbeTrace {
    public static int $lockDepth = 0
    public static int $arenaDepth = 0
    public static int $mutexCreates = 0
    public static int $nextSock = 0
    public static int $dialCalls = 0
    public static int $sendCalls = 0
    public static int $recvCalls = 0
    public static int $closeCalls = 0
    public static int $plainCloseCalls = 0
    public static int $lastRecvLimit = 0
    public static bool $lockHeldDuringIO = false
}
private func probe_mutex_new(): int {
    ProbeTrace::$mutexCreates = ProbeTrace::$mutexCreates + 1
    return 500 + ProbeTrace::$mutexCreates
}
private func probe_mutex_lock(int $lock): void {
    guard ($lock == 501 && ProbeTrace::$lockDepth == 0) : { throw "bad mutex lock" }
    ProbeTrace::$lockDepth = ProbeTrace::$lockDepth + 1
}
private func probe_mutex_unlock(int $lock): void {
    guard ($lock == 501 && ProbeTrace::$lockDepth == 1) : { throw "bad mutex unlock" }
    ProbeTrace::$lockDepth = ProbeTrace::$lockDepth - 1
}
private func probe_arena_pause(): bool {
    bool $prev = ProbeTrace::$arenaDepth > 0
    ProbeTrace::$arenaDepth = ProbeTrace::$arenaDepth + 1
    return $prev
}
private func probe_arena_resume(bool $prev): void {
    ProbeTrace::$arenaDepth = ProbeTrace::$arenaDepth - 1
    guard (ProbeTrace::$arenaDepth >= 0) : { throw "bad arena resume" }
}
private func probe_view_set_tls_id(mixed $socket, int $id): void {
    int $base = $socket
    unsafe {
        explicit *int $slot = $base + 32
        (*$slot) = $id
    }
}
private func probe_view_tls_id(mixed $socket): int {
    int $base = $socket
    int $id = 0
    unsafe {
        explicit *int $slot = $base + 32
        $id = *$slot
    }
    return $id
}
private func probe_tcp_close_plain(mixed $socket): void {
    (ProbeTrace::$lockDepth != 0) ? { ProbeTrace::$lockHeldDuringIO = true }
    ProbeTrace::$plainCloseCalls = ProbeTrace::$plainCloseCalls + 1
    echo "plain_close"
}
private func probe_socket_send_raw(mixed $socket, int $base, int $len): int {
    throw "plain send must not be called for TLS socket"
}
private func probe_tcp_read_plain(mixed $socket, int $limit): string {
    throw "plain receive must not be called for TLS socket"
}
public class ProbeTLSSocketHooks {
    public static mixed $send = null
    public static mixed $receive = null
    public static mixed $close = null
}
public class ProbeStore {
    private static int $lock = 0
    public static func registryMutex(): int {
        (ProbeStore::$lock == 0) ? { ProbeStore::$lock = probe_mutex_new() }
        return ProbeStore::$lock
    }
}
public class ProbeResumeCache {}
public class ProbePureTLSSession {
    private mixed $sock = null
    public func Init(mixed $sock): void { $this->sock = $sock }
    public static func dial(string $host, int $port, mixed $store = null, mixed $cache = null): ProbePureTLSSession {
        (ProbeTrace::$lockDepth != 0) ? { ProbeTrace::$lockHeldDuringIO = true }
        ProbeTrace::$dialCalls = ProbeTrace::$dialCalls + 1
        ($host == "cancel_exact") ? { throw "ExecutionCancelled: task cancelled" }
        ($host == "cancel_case") ? { throw "Task cancelled during handshake" }
        ($host == "badcert") ? { throw "X.509 certificate verification failed" }
        int $base = 0
        unsafe { $base = __joss_managed_alloc(96) }
        unsafe {
            explicit *int $slot = $base + 32
            (*$slot) = 0
        }
        return new ProbePureTLSSession($base)
    }
    public func socket(): mixed { return $this->sock }
    public func writeString(string $data): int {
        (ProbeTrace::$lockDepth != 0) ? { ProbeTrace::$lockHeldDuringIO = true }
        ProbeTrace::$sendCalls = ProbeTrace::$sendCalls + 1
        echo "send:" . $data
        return strlen($data)
    }
    public func readAvailableString(int $limit): string {
        (ProbeTrace::$lockDepth != 0) ? { ProbeTrace::$lockHeldDuringIO = true }
        ProbeTrace::$recvCalls = ProbeTrace::$recvCalls + 1
        ProbeTrace::$lastRecvLimit = $limit
        echo "recv:" . strval($limit)
        return "pong"
    }
    public func close(bool $expired = false): void {
        (ProbeTrace::$lockDepth != 0) ? { ProbeTrace::$lockHeldDuringIO = true }
        ProbeTrace::$closeCalls = ProbeTrace::$closeCalls + 1
        echo ($expired ? "tls_expired" : "tls_close")
    }
}
`)

	source.WriteString(tlsPureSrc)
	source.WriteString("\n")
	source.WriteString(extractJossFunc(t, sockNativeSrc, "public func __joss_native_Socket_send(", "__joss_native_Socket_send"))
	source.WriteString(extractJossFunc(t, sockNativeSrc, "public func __joss_native_Socket_receive(", "__joss_native_Socket_receive"))
	source.WriteString(extractJossFunc(t, sockNativeSrc, "public func __joss_native_Socket_close(", "__joss_native_Socket_close"))
	source.WriteString(`
// Invalid ports return null before dialing.
guard (__joss_native_Socket_tls("valid", "0") === null) : { throw "port 0 accepted" }
guard (__joss_native_Socket_tls("valid", "70000") === null) : { throw "port 70000 accepted" }
guard (ProbeTrace::$dialCalls == 0) : { throw "dialed invalid port" }

// Happy path: register, send/receive hook dispatch, idempotent double-close.
mixed $first = __joss_native_Socket_tls("valid", "443")
guard ($first != null) : { throw "valid dial returned null" }
guard (probe_view_tls_id($first) == 1) : { throw "tls id not stored at offset 32" }
guard (ProbePureTLSRegistry::get(1) != null) : { throw "session 1 missing from registry" }
guard (__joss_native_Socket_send($first, "ping") == 4) : { throw "send returned wrong count" }
guard (__joss_native_Socket_receive($first, 16) == "pong") : { throw "receive payload mismatch" }
guard (__joss_native_Socket_receive($first, 0) == "pong" && ProbeTrace::$lastRecvLimit == 4096) : { throw "default receive limit mismatch" }
__joss_native_Socket_close($first)
guard (probe_view_tls_id($first) == 0) : { throw "pureTlsId not cleared on close" }
guard (ProbePureTLSRegistry::get(1) === null) : { throw "session 1 not removed on close" }
__joss_native_Socket_close($first)
guard (ProbeTrace::$closeCalls == 1 && ProbeTrace::$plainCloseCalls == 1) : { throw "double close mismatch" }

// Missing session fallback in close hook must clear slot and call plain close.
mixed $stale = $first
probe_view_set_tls_id($stale, 99)
__joss_native_Socket_close($stale)
guard (probe_view_tls_id($stale) == 0 && ProbeTrace::$closeCalls == 1 && ProbeTrace::$plainCloseCalls == 2) : { throw "missing session fallback failed" }

// Missing session behavior in send and receive hooks.
mixed $sendHook = ProbeTLSSocketHooks::$send
bool $sendMissingThrew = false
try {
    $sendHook(99, "x")
} catch ($err) {
    $sendMissingThrew = (strval($err) == "TLS connection is closed")
}
guard ($sendMissingThrew) : { throw "send hook on missing session did not throw" }
mixed $recvHook = ProbeTLSSocketHooks::$receive
guard ($recvHook(99, 16) == "") : { throw "receive hook on missing session not empty" }

// Cancellation errors normalize and rethrow exact ExecutionCancelled message.
bool $c1 = false
try { mixed $s1 = __joss_native_Socket_tls("cancel_exact", "443") } catch ($err) {
    $c1 = (strval($err) == "ExecutionCancelled: task cancelled")
}
bool $c2 = false
try { mixed $s2 = __joss_native_Socket_tls("cancel_case", "443") } catch ($err) {
    $c2 = (strval($err) == "ExecutionCancelled: task cancelled")
}
guard ($c1 && $c2) : { throw "cancellation not normalized/rethrown" }

// Non-cancel failure returns null without registering a session.
mixed $failed = __joss_native_Socket_tls("badcert", "443")
guard ($failed === null) : { throw "badcert dial did not return null" }
guard (ProbePureTLSRegistry::get(2) === null) : { throw "failed dial registered session" }

mixed $idle = __joss_native_Socket_tls("valid", "443")
guard (probe_view_tls_id($idle) == 2) : { throw "idle session missing" }
ProbePureTLSRegistry::finish(2, $idle, true)
guard (probe_view_tls_id($idle) == 0 && ProbePureTLSRegistry::get(2) === null) : { throw "idle session retained" }
guard (ProbeTrace::$closeCalls == 2 && ProbeTrace::$plainCloseCalls == 2) : { throw "expiry close count" }
guard (!ProbeTrace::$lockHeldDuringIO) : { throw "mutex held during blocking IO" }
guard (ProbeTrace::$lockDepth == 0 && ProbeTrace::$arenaDepth == 0 && ProbeTrace::$mutexCreates == 1) : { throw "lock/arena imbalance lock=" . strval(ProbeTrace::$lockDepth) . " arena=" . strval(ProbeTrace::$arenaDepth) . " mutex=" . strval(ProbeTrace::$mutexCreates) }
echo "LIFECYCLE_OK"
`)

	fixture := strings.NewReplacer(
		"JossPureTLSRegistry", "ProbePureTLSRegistry",
		"JossX509Store", "ProbeStore",
		"JossTLSResumeCache", "ProbeResumeCache",
		"__joss_open_tls_transport", "probe_open_tls_transport",
		"JossPureTLSSession", "ProbePureTLSSession",
		"JossTLSSocketHooks", "ProbeTLSSocketHooks",
		"fn_Mutex_", "probe_mutex_",
		"joss_req_arena_", "probe_arena_",
		"__joss_view_set_tls_id", "probe_view_set_tls_id",
		"__joss_view_tls_id", "probe_view_tls_id",
		"__joss_tcp_close_plain", "probe_tcp_close_plain",
		"__joss_native_Socket_", "probe_Socket_",
		"__joss_socket_send_raw", "probe_socket_send_raw",
		"__joss_tcp_read_plain", "probe_tcp_read_plain",
		"Socket $socket", "mixed $socket",
	).Replace(source.String())

	p := lowerTestProgram(t, fixture, "<std/net/tls_probe.joss>", backend.HostTarget(), true)
	result, err := backend.BuildProgram(p, backend.BuildOptions{OutputPath: filepath.Join(t.TempDir(), "tls.exe"), Backend: backend.BackendAuto})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, result.OutputPath).CombinedOutput()
	const want = "send:ping recv:16 recv:4096 tls_close plain_close plain_close tls_expired LIFECYCLE_OK"
	if err != nil || strings.Join(strings.Fields(string(output)), " ") != want {
		t.Fatalf("TLS lifecycle %q (want %q): %v", output, want, err)
	}
}

// Verify JossX509Store::defaultStore() caches and reuses the same store
// instance across repeated calls with identical env vars, reloads whenever
// JOSS_CA_BUNDLE/SSL_CERT_FILE/CURL_CA_BUNDLE changes, and never references
// or loads libssl, libcrypto, or crypt32.dll.
func TestSocketTLSSharedContextAndHandleCache(t *testing.T) {
	storeBytes, err := os.ReadFile(filepath.Join("..", "..", "std", "auth", "x509_store.joss"))
	if err != nil {
		t.Fatal(err)
	}
	storeSrc := strings.ReplaceAll(string(storeBytes), "\r\n", "\n")

	for _, rel := range []string{
		filepath.Join("..", "..", "std", "auth", "x509_store.joss"),
		filepath.Join("..", "..", "std", "auth", "tls_pure_session.joss"),
		filepath.Join("..", "..", "std", "net", "socket_tls_pure.joss"),
	} {
		data, err := os.ReadFile(rel)
		if err != nil {
			t.Fatal(err)
		}
		lower := bytes.ToLower(data)
		for _, forbidden := range [][]byte{[]byte("libssl"), []byte("libcrypto"), []byte("crypt32.dll")} {
			if bytes.Contains(lower, forbidden) {
				t.Fatalf("%s must not reference %q", rel, forbidden)
			}
		}
	}

	_, defaultTail, ok := strings.Cut(storeSrc, "public static func defaultStore()")
	if !ok {
		t.Fatal("missing defaultStore() in std/auth/x509_store.joss")
	}
	defaultBody, _, ok := strings.Cut(defaultTail, "\n    }")
	if !ok {
		t.Fatal("unterminated defaultStore() in std/auth/x509_store.joss")
	}
	_, mutexTail, ok := strings.Cut(storeSrc, "private static func publishMutex(")
	if !ok {
		t.Fatal("missing publishMutex in X.509 store")
	}
	mutexBody, _, ok := strings.Cut(mutexTail, "public static func poolMutex(")
	if !ok || !strings.Contains(mutexBody, "private static func cacheMutex(") {
		t.Fatal("missing cacheMutex in X.509 store")
	}

	x509Replacer := strings.NewReplacer(
		"JossX509Store", "ProbeX509Store",
		"joss_sched_event_", "probe_event_",
		"fn_Mutex_", "probe_mutex_",
		"joss_req_arena_", "probe_arena_",
		"env(", "probe_env(",
	)
	adaptedMutexBody := x509Replacer.Replace(mutexBody)
	adaptedDefaultBody := x509Replacer.Replace(defaultBody)

	probeTemplate := `
public class ProbeStoreTrace {
    public static bool $publishing = false
    public static string $jossCA = "/ca/a.pem"
    public static string $sslCert = ""
    public static string $curlCA = ""
    public static int $loadCalls = 0
    public static int $mutexCreates = 0
    public static int $lockDepth = 0
    public static int $arenaDepth = 0
}
private func probe_event_lock(): void {
    guard (!ProbeStoreTrace::$publishing) : { throw "nested publication lock" }
    ProbeStoreTrace::$publishing = true
}
private func probe_event_unlock(): void {
    guard (ProbeStoreTrace::$publishing) : { throw "unbalanced publication lock" }
    ProbeStoreTrace::$publishing = false
}
private func probe_env(string $name, string $fallback): string {
    ($name == "JOSS_CA_BUNDLE") ? { return ProbeStoreTrace::$jossCA }
    ($name == "SSL_CERT_FILE") ? { return ProbeStoreTrace::$sslCert }
    ($name == "CURL_CA_BUNDLE") ? { return ProbeStoreTrace::$curlCA }
    return $fallback
}
private func probe_mutex_new(): int {
    guard (!ProbeStoreTrace::$publishing && ProbeStoreTrace::$arenaDepth > 0) : { throw "mutex allocation inside lock or request arena" }
    ProbeStoreTrace::$mutexCreates = ProbeStoreTrace::$mutexCreates + 1
    return 700 + ProbeStoreTrace::$mutexCreates
}
private func probe_mutex_lock(int $lock): void {
    guard ($lock == 701 && ProbeStoreTrace::$lockDepth == 0) : { throw "bad lock" }
    ProbeStoreTrace::$lockDepth = ProbeStoreTrace::$lockDepth + 1
}
private func probe_mutex_unlock(int $lock): void {
    guard ($lock == 701 && ProbeStoreTrace::$lockDepth == 1) : { throw "bad unlock" }
    ProbeStoreTrace::$lockDepth = ProbeStoreTrace::$lockDepth - 1
}
private func probe_arena_pause(): bool {
    bool $prev = ProbeStoreTrace::$arenaDepth > 0
    ProbeStoreTrace::$arenaDepth = ProbeStoreTrace::$arenaDepth + 1
    return $prev
}
private func probe_arena_resume(bool $prev): void {
    ProbeStoreTrace::$arenaDepth = ProbeStoreTrace::$arenaDepth - 1
    guard (ProbeTraceOk($prev)) : { throw "bad arena resume" }
}
private func ProbeTraceOk(bool $prev): bool {
    return ProbeStoreTrace::$arenaDepth >= 0
}
public class ProbeX509Store {
    private static int $cacheLock = 0
    private static int $poolLock = 0
    private static int $registryLock = 0
    private static string $cachedKey = ""
    private static ProbeX509Store|null $cachedStore = null
    public int $gen = 0
    public func Init(): void { $this->gen = 0 }
    public func loadSystemBundle(): int {
        ProbeStoreTrace::$loadCalls = ProbeStoreTrace::$loadCalls + 1
        $this->gen = ProbeStoreTrace::$loadCalls
        return 1
    }
    private static func cacheMutex(): int {
        return 0
    }
    public static func defaultStore() : ProbeX509Store {
        return new ProbeX509Store()
    }
}
ProbeX509Store $first = ProbeX509Store::defaultStore()
guard ($first->gen == 1 && ProbeStoreTrace::$loadCalls == 1) : { throw "initial store load mismatch" }
$first->gen = 101
int $i = 0
while ($i < 10) {
    ProbeX509Store $same = ProbeX509Store::defaultStore()
    guard ($same->gen == 101 && ProbeStoreTrace::$loadCalls == 1) : { throw "store not cached" }
    $i = $i + 1
}
ProbeStoreTrace::$jossCA = "/ca/b.pem"
ProbeX509Store $reloaded1 = ProbeX509Store::defaultStore()
guard ($reloaded1->gen == 2 && $first->gen == 101 && ProbeStoreTrace::$loadCalls == 2) : { throw "store did not reload on JOSS_CA_BUNDLE change" }
$reloaded1->gen = 202
guard (ProbeX509Store::defaultStore()->gen == 202 && ProbeStoreTrace::$loadCalls == 2) : { throw "reloaded store not reused" }

ProbeStoreTrace::$sslCert = "/ca/ssl.pem"
ProbeX509Store $reloaded2 = ProbeX509Store::defaultStore()
guard ($reloaded2->gen == 3 && $reloaded1->gen == 202 && ProbeStoreTrace::$loadCalls == 3) : { throw "store did not reload on SSL_CERT_FILE change" }

ProbeStoreTrace::$curlCA = "/ca/curl.pem"
ProbeX509Store $reloaded3 = ProbeX509Store::defaultStore()
guard ($reloaded3->gen == 4 && $reloaded2->gen == 3 && ProbeStoreTrace::$loadCalls == 4) : { throw "store did not reload on CURL_CA_BUNDLE change" }

guard (!ProbeStoreTrace::$publishing && ProbeStoreTrace::$lockDepth == 0 && ProbeStoreTrace::$arenaDepth == 0 && ProbeStoreTrace::$mutexCreates == 1) : { throw "cache lock/arena imbalance" }
echo ProbeStoreTrace::$loadCalls
echo ProbeStoreTrace::$mutexCreates
`
	fixture := strings.Replace(
		probeTemplate,
		"private static func cacheMutex(): int {\n        return 0\n    }",
		"private static func publishMutex("+adaptedMutexBody,
		1,
	)
	fixture = strings.Replace(
		fixture,
		"public static func defaultStore() : ProbeX509Store {\n        return new ProbeX509Store()\n    }",
		"public static func defaultStore()"+adaptedDefaultBody+"\n    }",
		1,
	)

	for _, target := range []backend.Target{
		{OS: "linux", Arch: "amd64"},
		{OS: "darwin", Arch: "arm64"},
	} {
		_ = lowerTestProgram(t, fixture, "<std/auth/x509_cache_probe.joss>", target, true)
	}
	p := lowerTestProgram(t, fixture, "<std/auth/x509_cache_probe.joss>", backend.HostTarget(), true)
	probeRes, err := backend.BuildProgram(p, backend.BuildOptions{OutputPath: filepath.Join(t.TempDir(), "x509_cache_probe.exe"), Backend: backend.BackendAuto})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	probeOut, err := exec.CommandContext(ctx, probeRes.OutputPath).CombinedOutput()
	if err != nil || strings.Join(strings.Fields(string(probeOut)), " ") != "4 1" {
		t.Fatalf("X509 store cache probe = %q (want %q): %v", probeOut, "4 1", err)
	}

	// Real stdlib JossX509Store::defaultStore() integration check + zero-OpenSSL binary/maps audit.
	now := time.Now().UTC()
	caKey := x509TestRSAKey(t, 2048)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Joss Cache Test CA"},
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		MaxPathLen:            1,
	}
	_, caPEM := x509TestSign(t, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	workDir := t.TempDir()
	bundlePath := filepath.Join(workDir, "bundle.pem")
	if err := os.WriteFile(bundlePath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	caKey2 := x509TestRSAKey(t, 2048)
	caTmpl2 := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Joss Cache Test CA 2"},
		SignatureAlgorithm:    x509.SHA256WithRSA,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		MaxPathLen:            1,
	}
	_, caPEM2 := x509TestSign(t, caTmpl2, caTmpl2, &caKey2.PublicKey, caKey2)
	extraPath := filepath.Join(workDir, "extra.pem")
	if err := os.WriteFile(extraPath, caPEM2, 0600); err != nil {
		t.Fatal(err)
	}

	realSrc := `
JossX509Store $first = JossX509Store::defaultStore()
guard ($first->count() == 1) : { throw "expected 1 CA anchor loaded" }
string $bundle = strval(env("JOSS_CA_BUNDLE", ""))
file_put_contents($bundle, "")
string $extra = file_get_contents("extra.pem")
guard ($first->addPEMBundle($extra) == 1 && $first->count() == 2) : { throw "expected extra CA anchor added" }
int $i = 0
while ($i < 5) {
    JossX509Store $again = JossX509Store::defaultStore()
    guard ($again->count() == 2) : { throw "defaultStore reloaded or returned new instance" }
    $i = $i + 1
}
echo "X509_CACHE_OK\n"
`
	realProg := lowerTestProgram(t, realSrc, "x509_real_cache", backend.HostTarget(), true)
	realRes, err := backend.BuildProgram(realProg, backend.BuildOptions{OutputPath: filepath.Join(workDir, "x509_real_cache.exe"), Backend: backend.BackendAuto})
	if err != nil {
		t.Fatal(err)
	}
	binBytes, err := os.ReadFile(realRes.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	binLower := bytes.ToLower(binBytes)
	for _, forbidden := range [][]byte{[]byte("libssl"), []byte("libcrypto"), []byte("crypt32.dll")} {
		if bytes.Contains(binLower, forbidden) {
			t.Fatalf("compiled binary unexpectedly references %q", forbidden)
		}
	}
	if runtime.GOOS == "linux" {
		ef, err := elf.Open(realRes.OutputPath)
		if err != nil {
			t.Fatalf("open compiled ELF %s: %v", realRes.OutputPath, err)
		}
		libs, err := ef.ImportedLibraries()
		_ = ef.Close()
		if err != nil {
			t.Fatalf("inspect ELF DT_NEEDED libraries: %v", err)
		}
		for _, lib := range libs {
			lowerLib := strings.ToLower(lib)
			if strings.Contains(lowerLib, "libssl") || strings.Contains(lowerLib, "libcrypto") {
				t.Fatalf("compiled ELF links unexpected OpenSSL library %q", lib)
			}
		}
	}
	cmd := exec.CommandContext(ctx, realRes.OutputPath)
	cmd.Dir = workDir
	cmd.Env = x509CleanBundleEnv("JOSS_CA_BUNDLE=" + bundlePath)
	realOut, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(realOut), "X509_CACHE_OK") {
		t.Fatalf("real X509 cache executable failed: %q: %v", realOut, err)
	}
}
