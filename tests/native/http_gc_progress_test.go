package native_test

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Hold managed bytes across overlapping requests. The listener should be able
// to collect before the clients finish, even without a quiet socket poll.
func TestNativeHTTPCollectionUnderContinuousLoad(t *testing.T) {
	const source = `var $server = Socket::listen("127.0.0.1",env("PORT"))
guard ($server != null) : { throw "listener failed" }
__joss_http_serve_concurrent($server, func(Socket $client, string $request): void {
    string $allocation = str_repeat("abcd", 32768)
    (str_contains($request,"GET /hold ")) ? {
        file_put_contents(env("WAITING_PATH"),"ready")
        while (!file_exists(env("RELEASE_PATH"))) {
            usleep(1000)
        }
    } : (str_contains($request,"GET /release ")) ? {
        file_put_contents(env("RELEASE_PATH"),"ok")
    } : {
        // Exceed one listener poll interval. Refilling every available slot
        // on each timeout keeps a full queue from ever reaching a safepoint.
        usleep(30000)
    }
    guard (strlen($allocation) == 131072) : { throw "damaged allocation" }
    string $body = strval(Memory::gcStats()["collections"])
    __joss_tcp_write($client,"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " . strval(strlen($body)) . "\r\n\r\n" . $body)
    $client->close()
}, true, true)
`
	dir := t.TempDir()
	src := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(src, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	bin, out, err := wbBuildWithCLI(t, dir, src, "continuous", "native")
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	for _, mode := range []string{"jit", "aot"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(bin)
			if mode == "jit" {
				cmd = exec.Command(wbBuildJossCLI(t), "run", src)
			}
			cmd.Dir = dir
			port := allocFreePort(t)
			waiting := filepath.Join(dir, mode+".waiting")
			cmd, logs := startServerCommand(t, cmd, port, []string{"JOSS_HTTP_WORKERS=4", "JOSS_HTTP_SERIAL=0", "WAITING_PATH=" + waiting, "RELEASE_PATH=" + waiting + ".release"})
			var requests sync.WaitGroup
			defer func() {
				stopTestServer(t, cmd)
				requests.Wait()
				if t.Failed() {
					t.Log(logs.String())
				}
			}()
			client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
			get := func(path string) (int, error) {
				resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/%s", port, path))
				if err != nil {
					return 0, err
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != 200 {
					return 0, fmt.Errorf("%s status=%d body=%q read=%v", path, resp.StatusCode, body, err)
				}
				return strconv.Atoi(string(body))
			}
			const clients = 12
			type sample struct {
				runs int
				err  error
			}
			results := make(chan sample, clients*24)
			for range clients {
				requests.Go(func() {
					for range 24 {
						runs, err := get("load")
						results <- sample{runs, err}
						if err != nil {
							return
						}
					}
				})
			}
			low, high := -1, 0
			for i := range clients * 24 {
				result := <-results
				if result.err != nil {
					t.Fatal(result.err)
				}
				if i >= clients*4 && i < clients*20 {
					if low < 0 {
						low = result.runs
					}
					high = max(high, result.runs)
				}
			}
			if high <= low {
				t.Fatalf("no collection during sustained requests: %d to %d", low, high)
			}
			// A handler awaiting another peer must not deadlock a GC drain.
			held := make(chan error, 1)
			requests.Go(func() { _, err := get("hold"); held <- err })
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := os.Stat(waiting); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("blocking handler never entered")
				}
				time.Sleep(time.Millisecond)
			}
			for range 12 {
				if _, err := get("load"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := get("release"); err != nil {
				t.Fatal(err)
			}
			if err := <-held; err != nil {
				t.Fatal(err)
			}
		})
	}
}
