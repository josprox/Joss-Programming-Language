package std

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Guard against reintroducing per-connection dlclose(libssl) or
// SSL_CTX_free/SSL_CTX_set_default_verify_paths in stdlib TLS owners.
func TestStdlibTLSCachingContract(t *testing.T) {
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	posix := read(filepath.Join("sys", "tls_library.posix.joss"))
	if !strings.Contains(posix, "__JossOpenSSLProvider::$sslModule") {
		t.Fatal("tls_library.posix.joss must cache libssl handle process-wide")
	}
	if !strings.Contains(posix, "joss_sched_event_lock()") {
		t.Fatal("tls_library.posix.joss must guard cached handle access with joss_sched_event_lock")
	}
	_, unloadBody, ok := strings.Cut(posix, "public func __joss_ssl_unload(")
	if !ok {
		t.Fatal("missing __joss_ssl_unload in tls_library.posix.joss")
	}
	if strings.Contains(unloadBody, "dlclose(") {
		t.Fatal("__joss_ssl_unload in tls_library.posix.joss must be a no-op (never dlclose per socket)")
	}

	win := read(filepath.Join("sys", "tls_library.windows.joss"))
	if !strings.Contains(win, "__JossOpenSSLProvider::$sslModule") {
		t.Fatal("tls_library.windows.joss must cache libssl handle process-wide")
	}
	_, winUnloadBody, ok := strings.Cut(win, "public func __joss_ssl_unload(")
	if !ok {
		t.Fatal("missing __joss_ssl_unload in tls_library.windows.joss")
	}
	if strings.Contains(winUnloadBody, "FreeLibrary(") {
		t.Fatal("__joss_ssl_unload in tls_library.windows.joss must be a no-op (never unload while shared SSL_CTX* lives)")
	}

	tlsLib := read(filepath.Join("net", "tls_library.joss"))
	if !strings.Contains(tlsLib, "__JossTLSContextCache::$clientContext") {
		t.Fatal("std/net/tls_library.joss must cache shared verified client SSL_CTX*")
	}
	if !strings.Contains(tlsLib, "joss_sched_event_lock()") {
		t.Fatal("std/net/tls_library.joss must guard shared SSL_CTX* publication with joss_sched_event_lock")
	}

	sockObj := read(filepath.Join("net", "socket_object.joss"))
	_, handshakeTail, ok := strings.Cut(sockObj, "private func __joss_tls_handshake(")
	if !ok {
		t.Fatal("missing __joss_tls_handshake in std/net/socket_object.joss")
	}
	handshakeBody, _, ok := strings.Cut(handshakeTail, "\n}")
	if !ok {
		t.Fatal("unterminated __joss_tls_handshake in std/net/socket_object.joss")
	}
	if strings.Contains(handshakeBody, "$socket + 16") {
		t.Fatal("__joss_tls_handshake must not store shared SSL_CTX* in per-socket slot $socket+16")
	}
	if strings.Contains(handshakeBody, "joss_tls_trust(") || strings.Contains(handshakeBody, "joss_tls_verify(") {
		t.Fatal("__joss_tls_handshake must not mutate shared SSL_CTX* trust/verify per socket")
	}
}
