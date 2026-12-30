package native_test

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNativeHTTPSAdaptivePool(t *testing.T) {
	now := time.Now()
	fix := newECDSAFixture(t, now.Add(-time.Hour), now.Add(time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, fix.caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	var arrived atomic.Int32
	all := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/parallel" {
			if arrived.Add(1) == 5 {
				close(all)
			}
			select {
			case <-all:
			case <-r.Context().Done():
				return
			case <-time.After(15 * time.Second):
				w.WriteHeader(504)
				return
			}
		}
		if r.URL.Path == "/close" {
			w.Header().Set("Connection", "close")
		}
		fmt.Fprint(w, r.TLS.DidResume)
	})
	var urls []string
	var listeners []*countingListener
	for i := 0; i < 17; i++ {
		srv := httptest.NewUnstartedServer(handler)
		ln := &countingListener{Listener: srv.Listener}
		srv.Listener = ln
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{fix.tlsCert}, MinVersion: tls.VersionTLS13}
		srv.StartTLS()
		defer srv.Close()
		listeners = append(listeners, ln)
		urls = append(urls, srv.URL)
	}
	var src strings.Builder
	src.WriteString(`
public func probeHTTPS(string $url): string {
    map $result = Http::request("GET", $url)
    guard (intval($result["status"]) == 200) : { throw "HTTPS failed " . $url }
    return strval($result["body"])
}
`)
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&src, "var $job%d = async { return probeHTTPS(%q) }\n", i, urls[0]+"/parallel")
	}
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&src, "string $response%d = strval(await $job%d)\n", i, i)
	}
	for _, url := range urls {
		fmt.Fprintf(&src, "probeHTTPS(%q)\n", url+"/")
	}
	for _, url := range urls {
		fmt.Fprintf(&src, "probeHTTPS(%q)\n", url+"/")
	}
	fmt.Fprintf(&src, `
probeHTTPS(%q)
guard (probeHTTPS(%q) == "true") : { throw "Ticket lost after close" }
JossHTTPSPool::shutdown()
JossHTTPSPool::shutdown()
guard (probeHTTPS(%q) == "false") : { throw "Session survived shutdown" }
JossHTTPSPool::shutdown()
print("integrity=" . strval(__joss_memory_check_integrity()))
%s
print("TLS_PURE_HTTPS_OK")
`, urls[1]+"/close", urls[1]+"/", urls[1]+"/", linuxZeroOpenSSLCheckJoss())
	runPureHTTPSBinary(t, dir, "adaptivepool", src.String(), ca)
	for i, ln := range listeners {
		want := int32(1)
		if i == 0 {
			want = 5
		} else if i == 1 {
			want = 3
		}
		if got := ln.accepts.Load(); int32(got) != want {
			t.Errorf("origin %d: %d connections, want %d", i, got, want)
		}
	}
}

// Exercise the production sweep with synthetic timestamps and GC samples.
// Keep the fixture independent of wall time, network and machine load.
func TestNativeHTTPSIdlePolicy(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(wbRepoRoot(t), "std", "auth", "tls_pure_http.joss"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	prefix, _, ok := strings.Cut(s, "    private static func reserve(")
	if !ok {
		t.Fatal("missing pool policy")
	}
	fields, _, ok := strings.Cut(prefix, "    public func discard(")
	if !ok {
		t.Fatal("missing lease")
	}
	_, policy, ok := strings.Cut(prefix, "private class JossHTTPSOrigin")
	if !ok {
		t.Fatal("missing origin")
	}
	source := fields + "}\nprivate class JossHTTPSOrigin" + policy + `
    public static func verify(): void {
        guard (!__joss_memory_pressure_sample(0,0,10) && !__joss_memory_pressure_sample(1,-3,10) && !__joss_memory_pressure_sample(1,-1,10) && !__joss_memory_pressure_sample(1,10,10)) : { throw "false pressure" }
        guard (__joss_memory_pressure_sample(1,0,10) && __joss_memory_pressure_sample(1,9,10) && __joss_memory_pressure_sample(1,-2,10)) : { throw "missed pressure" }
        guard (JossHTTPSIdle::expired(8,9) && JossHTTPSIdle::expired(9,-1)) : { throw "invalid clock" }
        JossHTTPSOrigin $origin = new JossHTTPSOrigin("test")
        JossHTTPSPool::$origins[] = $origin
        JossHTTPSLease $active = $origin->checkout()
        JossHTTPSLease $idle = $origin->checkout()
        JossHTTPSLease $closed = $origin->checkout()
        $idle->since = 0
        $idle->socket = "open"
        $idle->busy = false
        $closed->since = 1
        $closed->busy = false
        array<JossHTTPSLease> $retired = []
        self::sweep(29999999999,false,$retired)
        guard (count($retired) == 0 && count($origin->slots) == 3) : { throw "early sweep" }
        self::sweep(30000000000,false,$retired)
        guard (count($retired) == 1 && count($origin->slots) == 2 && JossHTTPSIdle::$oldest == 1) : { throw "TTL boundary" }
        self::sweep(30000000000,true,$retired)
        guard (count($origin->slots) == 1 && $origin->slots[0]->busy && count(JossHTTPSPool::$origins) == 1) : { throw "lost busy lease" }
        $active->busy = false
        self::sweep(30000000001,true,$retired)
        guard (count(JossHTTPSPool::$origins) == 0) : { throw "leaked origin" }
    }
}
public class ProbeCache {}
public class ProbeIdentity {}
JossHTTPSPool::verify()
print("POOL_OK")
`
	source = strings.NewReplacer("JossHTTPS", "ProbeHTTPS", "JossTLSResumeCache", "ProbeCache", "JossTLSIdentity", "ProbeIdentity").Replace(source)
	runTLSProbe(t, t.TempDir(), "", source, "POOL_OK")
}
