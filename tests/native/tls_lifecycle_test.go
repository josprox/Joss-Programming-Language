package native_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	backend "github.com/jossecurity/joss/pkg/backend/native"
)

// Exercise the production Joss state machine even on hosts without OpenSSL.
// The adapter records handle ownership, including failed verification and
// cancellation before SSL_shutdown is legal.
func TestSocketTLSLifecycleTrace(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "std", "net", "socket_object.joss"))
	if err != nil {
		t.Fatal(err)
	}
	var source strings.Builder
	for _, name := range []string{"__joss_dispose_socket", "__joss_tls_handshake", "__joss_close_tls_socket", "__joss_tls_socket"} {
		start := "private func " + name + "("
		_, tail, ok := strings.Cut(strings.ReplaceAll(string(data), "\r\n", "\n"), start)
		if !ok {
			t.Fatal("missing " + name)
		}
		body, _, ok := strings.Cut(tail, "\n}")
		if !ok {
			t.Fatal("unterminated " + name)
		}
		source.WriteString(start + body + "\n}\n")
	}
	source.WriteString(`
 private func __joss_tcp_socket(string $host, string $port): mixed {
     int $base = 0
     unsafe { $base = allocProbe(96) }
     unsafe {
         explicit *int $descriptor = $base + 8
         (*$descriptor) = intval($port)
     }
     return $base
 }
 private func __joss_socket_address(mixed $value): int { int $base = $value return $base }
 private func joss_tls_open(): int { return 99 }
 private func joss_tls_bind(int $lib, int $socket): int { return 1 }
 private func joss_tls_method(int $lib): int { return 10 }
 private func joss_tls_context(int $lib, int $method): int { return 20 }
 private func joss_tls_trust(int $lib, int $context): int { echo "trust" return 1 }
 private func joss_tls_verify(int $lib, int $context, int $mode): int { echo $mode return 1 }
 private func joss_tls_session(int $lib, int $context): int { return 30 }
 private func joss_tls_sni(int $lib, int $ssl, string $host): int { echo "sni" return 1 }
 private func joss_tls_hostname(int $lib, int $ssl, string $host): int { echo $host return $host == "invalid" ? 0 : 1 }
 private func joss_tls_fd(int $lib, int $ssl, int $fd): int { echo "attach" return 1 }
 private func joss_tls_connect(int $socket, int $address, int $size, int $operation): int {
     guard ($address == 0 && $size == 0 && $operation == 0) : { throw "invalid TLS connect arguments" }
     echo "connect"
     int $fd = 0
     unsafe {
         explicit *int $descriptor = $socket + 8
         $fd = *$descriptor
     }
     return $fd == 2 ? -2 : 1
 }
 private func joss_tls_shutdown(int $socket, int $ssl): void { echo "shutdown" }
 private func joss_tls_free(int $socket, int $ssl): void { echo $ssl }
 private func joss_tls_free_context(int $socket, int $ctx): void { echo $ctx }
 private func joss_socket_release(int $fd): int { echo $fd return $fd == 3 ? -1 : 0 }
 private func joss_tls_unload(int $lib): void { echo $lib }
 mixed $first = __joss_tls_socket("valid", "0")
 __joss_close_tls_socket($first)
 __joss_close_tls_socket($first)
 mixed $second = __joss_tls_socket("invalid", "1")
 guard ($second === null) : { throw "invalid host accepted" }
 try { mixed $third = __joss_tls_socket("cancel", "2") } catch ($err) { echo $err }
 try {
    mixed $fourth = __joss_tls_socket("valid", "3")
    __joss_close_tls_socket($fourth)
 } catch ($err) { echo $err }
 `)
	fixture := strings.NewReplacer("allocProbe", "__joss_managed_alloc", "__joss_", "probe_", "joss_tls_", "probe_api_", "joss_socket_release", "probe_release").Replace(source.String())
	p := lowerTestProgram(t, fixture, "<std/net/tls_probe.joss>", backend.HostTarget(), true)
	result, err := backend.BuildProgram(p, backend.BuildOptions{OutputPath: filepath.Join(t.TempDir(), "tls.exe"), Backend: backend.BackendAuto})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, result.OutputPath).CombinedOutput()
	const want = "sni valid attach connect shutdown 30 0 99 " +
		"sni invalid 30 1 99 " +
		"sni cancel attach connect 30 2 99 ExecutionCancelled: task cancelled " +
		"sni valid attach connect shutdown 30 3 99 Socket::close failed"
	if err != nil || strings.Join(strings.Fields(string(output)), " ") != want {
		t.Fatalf("TLS lifecycle %q: %v", output, err)
	}
}

// Verify the production POSIX handle cache and shared SSL_CTX cache logic
// without requiring host OpenSSL. OpenSSL must be opened once, never unloaded
// per socket, and SSL_CTX_new + trust + verify must execute once across calls.
func TestSocketTLSSharedContextAndHandleCache(t *testing.T) {
	posixBytes, err := os.ReadFile(filepath.Join("..", "..", "std", "sys", "tls_library.posix.joss"))
	if err != nil {
		t.Fatal(err)
	}
	tlsBytes, err := os.ReadFile(filepath.Join("..", "..", "std", "net", "tls_library.joss"))
	if err != nil {
		t.Fatal(err)
	}
	posixSrc := strings.ReplaceAll(string(posixBytes), "\r\n", "\n")
	tlsSrc := strings.ReplaceAll(string(tlsBytes), "\r\n", "\n")

	// Strip extern "C" blocks from the two units so our probe stubs replace them.
	stripExtern := func(src string) string {
		for {
			idx := strings.Index(src, `extern "C"`)
			if idx < 0 {
				return src
			}
			end := strings.Index(src[idx:], "\n}")
			if end < 0 {
				return src
			}
			src = src[:idx] + src[idx+end+2:]
		}
	}
	var source strings.Builder
	source.WriteString(`
private class ProbeCounters {
    public static int $dlopenCalls = 0
    public static int $dlcloseCalls = 0
    public static int $ctxNewCalls = 0
    public static int $ctxFreeCalls = 0
    public static int $trustCalls = 0
    public static int $verifyCalls = 0
}
private func joss_sched_event_lock(): void {}
private func joss_sched_event_unlock(): void {}
private func __joss_ssl_library_name(int $index): string { return "libssl.so.3" }
private func __joss_crypto_library_name(int $index): string { return "libcrypto.so.3" }
private func dlopen(string $name, int $mode): int {
    ProbeCounters::$dlopenCalls = ProbeCounters::$dlopenCalls + 1
    return 7000 + ProbeCounters::$dlopenCalls
}
private func dlsym(int $lib, string $name): int {
    ($name == "SSL_CTX_new") ? { return 101 }
    ($name == "SSL_CTX_free") ? { return 102 }
    ($name == "SSL_CTX_set_default_verify_paths") ? { return 103 }
    ($name == "SSL_CTX_set_verify") ? { return 104 }
    return 0
}
private func dlclose(int $lib): int {
    ProbeCounters::$dlcloseCalls = ProbeCounters::$dlcloseCalls + 1
    return 0
}
private func __joss_ssl_invoke(int $entry, int $a, int $b, int $c, int $d): int {
    ($entry == 101) ? {
        ProbeCounters::$ctxNewCalls = ProbeCounters::$ctxNewCalls + 1
        return 9000 + ProbeCounters::$ctxNewCalls
    }
    ($entry == 102) ? {
        ProbeCounters::$ctxFreeCalls = ProbeCounters::$ctxFreeCalls + 1
        return 0
    }
    ($entry == 103) ? {
        ProbeCounters::$trustCalls = ProbeCounters::$trustCalls + 1
        return 1
    }
    ($entry == 104) ? {
        ProbeCounters::$verifyCalls = ProbeCounters::$verifyCalls + 1
        return 0
    }
    return 0
}
`)
	source.WriteString(stripExtern(posixSrc))
	source.WriteString("\n")
	source.WriteString(stripExtern(tlsSrc))
	source.WriteString(`
int $firstLib = __joss_ssl_open()
int $firstCtx = __joss_ssl_context($firstLib, 42)
int $i = 0
while ($i < 10) {
    int $lib = __joss_ssl_open()
    guard ($lib == $firstLib) : { throw "handle not cached" }
    int $ctx = __joss_ssl_context($lib, 42)
    guard ($ctx == $firstCtx) : { throw "context not cached" }
    __joss_ssl_unload($lib)
    $i = $i + 1
}
echo ProbeCounters::$dlopenCalls
echo ProbeCounters::$dlcloseCalls
echo ProbeCounters::$ctxNewCalls
echo ProbeCounters::$ctxFreeCalls
echo ProbeCounters::$trustCalls
echo ProbeCounters::$verifyCalls
`)
	fixture := strings.NewReplacer(
		"__joss_", "probe_",
		"joss_sched_event_lock", "probe_sched_lock",
		"joss_sched_event_unlock", "probe_sched_unlock",
		"__JossOpenSSLProvider", "ProbeOpenSSLProvider",
		"__JossTLSContextCache", "ProbeTLSContextCache",
		"dlopen", "probe_dlopen",
		"dlsym", "probe_dlsym",
		"dlclose", "probe_dlclose",
	).Replace(source.String())
	for _, target := range []backend.Target{
		{OS: "linux", Arch: "amd64"},
		{OS: "darwin", Arch: "arm64"},
	} {
		_ = lowerTestProgram(t, fixture, "<std/net/tls_cache_probe.joss>", target, true)
	}
	p := lowerTestProgram(t, fixture, "<std/net/tls_cache_probe.joss>", backend.HostTarget(), true)
	result, err := backend.BuildProgram(p, backend.BuildOptions{OutputPath: filepath.Join(t.TempDir(), "tls_cache.exe"), Backend: backend.BackendAuto})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, result.OutputPath).CombinedOutput()
	const want = "1 0 1 0 1 1"
	if err != nil || strings.Join(strings.Fields(string(output)), " ") != want {
		t.Fatalf("TLS cache counters = %q (want %q): %v", output, want, err)
	}
}
