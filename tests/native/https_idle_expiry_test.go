package native_test

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Count records after the response so closing TCP without attempting the
// encrypted TLS alert cannot pass this probe.
type idleTLSListener struct{ net.Listener }
type idleTLSConn struct {
	net.Conn
	received   atomic.Int64
	idleOffset atomic.Int64
}

func (l idleTLSListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &idleTLSConn{Conn: c}, nil
}
func (c *idleTLSConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.received.Add(int64(n))
	return n, err
}

func TestNativeHTTPSListenerExpiresIdle(t *testing.T) {
	const source = `var $server = Socket::listen("127.0.0.1", env("PORT"))
guard ($server != null) : { throw "listener failed" }
__joss_http_serve_concurrent($server, func(Socket $client, string $request): void {
    (str_contains($request, "/begin")) ? {
        map $response = Http::request("GET",env("URL"))
        guard (intval($response["status"]) == 200) : { throw "request failed" }
    }
    __joss_tcp_write($client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    $client->close()
}, env("WORK") == "yes", true)
`
	dir := t.TempDir()
	src := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(src, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	cli := wbBuildJossCLI(t)
	exe, out, err := wbBuildWithCLI(t, dir, src, "idle", "auto")
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	for _, mode := range []string{"jit", "aot"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			// No inbound traffic or new checkout between the completed request and observed TLS closure.
			now := time.Now()
			fix := newECDSAFixture(t, now.Add(-time.Hour), now.Add(time.Hour), []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
			ca := filepath.Join(t.TempDir(), "ca.pem")
			if err := os.WriteFile(ca, fix.caPEM, 0600); err != nil {
				t.Fatal(err)
			}
			idle := make(chan time.Time, 2)
			closed := make(chan time.Time, 2)
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ready") }))
			s.Listener = idleTLSListener{s.Listener}
			s.Config.ConnState = func(conn net.Conn, state http.ConnState) {
				c := conn.(*tls.Conn).NetConn().(*idleTLSConn)
				if state == http.StateIdle {
					c.idleOffset.Store(c.received.Load())
					idle <- time.Now()
				}
				if state == http.StateClosed && c.idleOffset.Load() > 0 {
					if n := c.received.Load() - c.idleOffset.Load(); n < 24 {
						t.Errorf("expected an encrypted closure alert, received %d bytes after idle", n)
					}
					closed <- time.Now()
				}
			}
			version := uint16(tls.VersionTLS13)
			if mode == "jit" {
				version = tls.VersionTLS12
			}
			s.TLS = &tls.Config{Certificates: []tls.Certificate{fix.tlsCert}, MinVersion: version, MaxVersion: version}
			s.StartTLS()
			defer s.Close()
			port := allocFreePort(t)
			root := dir
			cmd := exec.Command(exe)
			workers := "yes"
			if mode == "jit" {
				cmd = exec.Command(cli, "run", src)
				workers = "no"
			}
			cmd.Dir = root
			cmd.Env = cleanPureTLSEnv("SSL_CERT_FILE="+ca, fmt.Sprintf("PORT=%v", port), "URL="+s.URL, "WORK="+workers)
			var buf bytes.Buffer
			cmd.Stdout = &buf
			cmd.Stderr = &buf
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { cmd.Process.Kill(); cmd.Wait(); t.Log(buf.String()) }()
			u := fmt.Sprintf("http://127.0.0.1:%v/", port)
			client := http.Client{Timeout: 10 * time.Second}
			probe := func(path string) bool {
				r, err := client.Get(u + path)
				if err != nil {
					return false
				}
				defer r.Body.Close()
				b, _ := io.ReadAll(r.Body)
				return string(b) == "ok"
			}
			for deadline := time.Now().Add(35 * time.Second); !probe(""); {
				if time.Now().After(deadline) {
					t.Fatal("listener not ready")
				}
				time.Sleep(200 * time.Millisecond)
			}
			if !probe("begin") {
				t.Fatal("request failed")
			}
			var start time.Time
			select {
			case start = <-idle:
			case <-time.After(2 * time.Second):
				t.Fatal("not idle")
			}
			select {
			case end := <-closed:
				dt := end.Sub(start)
				t.Log("closed", dt)
				if dt < 30*time.Second-100*time.Millisecond || dt > 35*time.Second {
					t.Fatal(dt)
				}
			case <-time.After(36 * time.Second):
				t.Fatal("not closed")
			}
			if !probe("") {
				t.Fatal("listener failed after idle")
			}
		})
	}
}
