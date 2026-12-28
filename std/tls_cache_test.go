package std

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Guard that OpenSSL wrapper units remain physically absent and that pure-Joss
// X.509 store and TLS session registry caching hold mutexes safely without
// holding locks across blocking I/O.
func TestStdlibTLSCachingContract(t *testing.T) {
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	assertAbsent := func(rel string) {
		t.Helper()
		if _, err := os.Stat(rel); !os.IsNotExist(err) {
			t.Fatalf("legacy OpenSSL file %s must be physically absent (err=%v)", rel, err)
		}
	}

	if matches, err := filepath.Glob(filepath.Join("sys", "tls_library.*.joss")); err != nil {
		t.Fatal(err)
	} else if len(matches) != 0 {
		t.Fatalf("legacy OpenSSL sys/tls_library.*.joss files must be absent, found %v", matches)
	}
	assertAbsent(filepath.Join("net", "tls_library.joss"))

	if matches, err := filepath.Glob(filepath.Join("net", "socket_tls*.joss")); err != nil {
		t.Fatal(err)
	} else if len(matches) != 1 || filepath.ToSlash(matches[0]) != "net/socket_tls_pure.joss" {
		t.Fatalf("expected only net/socket_tls_pure.joss under net/socket_tls*.joss, found %v", matches)
	}
	assertAbsent(filepath.Join("auth", "rsa_native.posix.joss"))
	assertAbsent(filepath.Join("auth", "rsa_native.windows.joss"))
	if matches, err := filepath.Glob(filepath.Join("auth", "rsa_native.*.joss")); err != nil {
		t.Fatal(err)
	} else if len(matches) != 0 {
		t.Fatalf("legacy platform-specific auth/rsa_native.*.joss files must be absent, found %v", matches)
	}

	x509Store := read(filepath.Join("auth", "x509_store.joss"))
	for _, forbidden := range []string{"libssl", "libcrypto", "crypt32", "SSL_CTX"} {
		if strings.Contains(x509Store, forbidden) {
			t.Fatalf("std/auth/x509_store.joss must not reference %q", forbidden)
		}
	}
	_, defaultTail, ok := strings.Cut(x509Store, "public static func defaultStore()")
	if !ok {
		t.Fatal("missing defaultStore() in std/auth/x509_store.joss")
	}
	defaultBody, _, ok := strings.Cut(defaultTail, "\n    }")
	if !ok {
		t.Fatal("unterminated defaultStore() in std/auth/x509_store.joss")
	}
	for _, required := range []string{
		"JossX509Store::$cachedStore",
		"JossX509Store::$cachedKey",
		"fn_Mutex_lock(",
		"defer {",
		"fn_Mutex_unlock(",
		"joss_req_arena_pause()",
		"joss_req_arena_resume(",
		"catch ($err)",
	} {
		if !strings.Contains(defaultBody, required) {
			t.Fatalf("JossX509Store::defaultStore() must contain %q", required)
		}
	}

	tlsPure := read(filepath.Join("net", "socket_tls_pure.joss"))
	for _, forbidden := range []string{"libssl", "libcrypto", "crypt32", "dlopen", "dlclose", "FreeLibrary", "SSL_CTX"} {
		if strings.Contains(tlsPure, forbidden) {
			t.Fatalf("std/net/socket_tls_pure.joss must not reference %q", forbidden)
		}
	}
	extractMethod := func(src, startMarker, endMarker, label string) string {
		t.Helper()
		_, tail, ok := strings.Cut(src, startMarker)
		if !ok {
			t.Fatalf("missing %s in std/net/socket_tls_pure.joss", label)
		}
		if endMarker == "" {
			return tail
		}
		body, _, ok := strings.Cut(tail, endMarker)
		if !ok {
			t.Fatalf("unterminated %s in std/net/socket_tls_pure.joss", label)
		}
		return body
	}

	ensureHooksBody := extractMethod(tlsPure, "public static func ensureHooks()", "public static func register(", "ensureHooks()")
	for _, required := range []string{
		"fn_Mutex_lock(",
		"defer fn_Mutex_unlock(",
		"joss_req_arena_pause()",
		"defer joss_req_arena_resume(",
		"JossTLSSocketHooks::$send =",
		"JossTLSSocketHooks::$receive =",
		"JossTLSSocketHooks::$close =",
		"JossPureTLSRegistry::$hooksRegistered = true",
	} {
		if !strings.Contains(ensureHooksBody, required) {
			t.Fatalf("JossPureTLSRegistry::ensureHooks() must contain %q", required)
		}
	}
	if strings.Contains(ensureHooksBody, "JossPureTLSSession::dial(") {
		t.Fatal("ensureHooks() must never dial while holding mutex")
	}

	registerBody := extractMethod(tlsPure, "public static func register(", "public static func get(", "register()")
	getBody := extractMethod(tlsPure, "public static func get(", "public static func take(", "get()")
	takeBody := extractMethod(tlsPure, "public static func take(", "public func __joss_native_Socket_tls(", "take()")
	for _, item := range []struct {
		name string
		body string
	}{
		{"register()", registerBody},
		{"get()", getBody},
		{"take()", takeBody},
	} {
		if !strings.Contains(item.body, "fn_Mutex_lock(") || !strings.Contains(item.body, "defer fn_Mutex_unlock(") {
			t.Fatalf("JossPureTLSRegistry::%s must guard session map with fn_Mutex_lock + defer fn_Mutex_unlock", item.name)
		}
		for _, blockingIO := range []string{"dial(", "writeString(", "readAvailableString(", "->close(", "__joss_tcp_close_plain("} {
			if strings.Contains(item.body, blockingIO) {
				t.Fatalf("JossPureTLSRegistry::%s must never perform blocking I/O (%q) while holding mutex", item.name, blockingIO)
			}
		}
	}
	if !strings.Contains(registerBody, "JossPureTLSRegistry::$sessions[$key]") {
		t.Fatal("JossPureTLSRegistry::register() must cache session in $sessions")
	}
	if !strings.Contains(registerBody, "joss_req_arena_pause()") || !strings.Contains(registerBody, "defer joss_req_arena_resume(") {
		t.Fatal("JossPureTLSRegistry::register() must pause request arena while storing session")
	}

	socketTLSBody := extractMethod(tlsPure, "public func __joss_native_Socket_tls(", "", "__joss_native_Socket_tls()")
	if strings.Contains(socketTLSBody, "fn_Mutex_lock(") || strings.Contains(socketTLSBody, "fn_Mutex_unlock(") {
		t.Fatal("__joss_native_Socket_tls() must not hold registry mutex across JossPureTLSSession::dial()")
	}
	for _, required := range []string{
		"JossPureTLSRegistry::ensureHooks()",
		"JossPureTLSSession::dial(",
		"JossPureTLSRegistry::register(",
		"__joss_view_set_tls_id(",
	} {
		if !strings.Contains(socketTLSBody, required) {
			t.Fatalf("__joss_native_Socket_tls() must contain %q", required)
		}
	}
}
