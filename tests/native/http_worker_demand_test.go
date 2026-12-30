package native_test

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeHTTPWorkerPolicy(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(wbRepoRoot(t), "std", "http", "runtime_helpers.joss"))
	if err != nil {
		t.Fatal(err)
	}
	_, tail, ok := strings.Cut(string(data), "private class JossHttpWorkers {")
	if !ok {
		t.Fatal("missing worker policy")
	}
	policy, _, ok := strings.Cut(tail, "public func Init(")
	if !ok {
		t.Fatal("missing worker constructor")
	}
	runTLSProbe(t, t.TempDir(), "", "private class ProbeWorkers {"+policy+`
}
guard (ProbeWorkers::target(0,4096) == 0 && ProbeWorkers::target(1,0) == 2 && ProbeWorkers::target(192,-1) == 384) : { throw "CPU policy" }
guard (ProbeWorkers::target(8,257) == 257 && ProbeWorkers::target(1,4096) == 4096) : { throw "worker override" }
guard (ProbeWorkers::queueSize(8,9223372036854775807) == 256 && ProbeWorkers::queueSize(8,1) == 16) : { throw "backpressure" }
int $started = 0
foreach ([true, true, false, true, false] as $pressure) {
    (ProbeWorkers::canGrow($started, $pressure)) ? {
        $started++
    }
}
guard ($started == 3 && ProbeWorkers::canGrow(0,true) && !ProbeWorkers::canGrow(1,true) && ProbeWorkers::canGrow(1,false)) : { throw "memory pressure and recovery" }
bool $failed = false
try {
    ProbeWorkers::queueSize(288230376151711744,9223372036854775807)
} catch ($err) {
    $failed = true
}
guard ($failed) : { throw "queue overflow" }
print("WORKERS_OK")
`, "WORKERS_OK")
}

func TestNativeHTTPWorkersStartOnDemand(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(src, []byte(`
public class Hello {
    public func fail(): string {
        file_put_contents("failure.marker", strval(Request::input("owner", "")))
        throw "expected handler error"
    }
    public func tasks(): string {
        guard (Request::input("owner", "") == "") : { throw "leaked request context" }
        map $stats = Memory::gcStats()
        return strval($stats["active_threads"])
    }
}
public class Main { Init main() { Server::start() } }
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "routes.joss"), []byte(`Router::get("/tasks", "Hello@tasks")
Router::get("/fail", "Hello@fail")`), 0600); err != nil {
		t.Fatal(err)
	}
	bin, out, err := wbBuildWithCLI(t, dir, src, "workers", "native")
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, mode := range []string{"jit", "aot", "serial", "masked", "debug"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(bin)
			if mode == "jit" {
				cmd = exec.Command(wbBuildJossCLI(t), "run", src)
			}
			cmd.Dir = dir
			serial := "0"
			if mode == "serial" {
				serial = "1"
			}
			port := allocFreePort(t)
			workers := "4096"
			recovery := mode == "masked" || mode == "debug"
			if recovery {
				workers = "1"
			}
			cmd, _ = startServerCommand(t, cmd, port, []string{"APP_ENV=local", "SECURITY_DECEPTION=true", "APP_DEBUG=" + strconv.FormatBool(mode == "debug"), "JOSS_HTTP_WORKERS=" + workers, "JOSS_HTTP_SERIAL=" + serial})
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			client := http.Client{Timeout: 5 * time.Second}
			if recovery {
				failed, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/fail?owner=%s", port, mode))
				if err != nil {
					t.Fatal(err)
				}
				failure, readErr := io.ReadAll(failed.Body)
				failed.Body.Close()
				marker, err := os.ReadFile(filepath.Join(dir, "failure.marker"))
				if err != nil || string(marker) != mode {
					t.Fatalf("handler marker %q, %v", marker, err)
				}
				want := 404
				if mode == "debug" {
					want = 500
				}
				if readErr != nil || failed.StatusCode != want || strings.Contains(string(failure), "expected handler error") != (mode == "debug") {
					t.Fatalf("failure status %d, want %d, body %q, error %v", failed.StatusCode, want, failure, readErr)
				}
			}
			res, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/tasks", port))
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			tasks, err := strconv.Atoi(strings.TrimSpace(string(body)))
			if err != nil || res.StatusCode != 200 || tasks > 3 || (mode == "serial") != (tasks == 0) || (recovery && tasks != 1) {
				t.Fatalf("status=%d tasks=%q", res.StatusCode, body)
			}
			t.Logf("%d active tasks", tasks)
		})
	}
}

func TestNativeHTTPWorkerRetirement(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(wbRepoRoot(t), "std", "http", "runtime_helpers.joss"))
	if err != nil {
		t.Fatal(err)
	}
	_, tail, ok := strings.Cut(string(data), "private class JossHttpWorkers {")
	if !ok {
		t.Fatal("missing worker policy")
	}
	policy, _, ok := strings.Cut(tail, "public func __joss_http_serve_concurrent")
	if !ok {
		t.Fatal("missing listener")
	}
	// The raw mutex ABI belongs to std. Use a single permit in the probe,
	// and expose the queue to stop its final worker before process exit.
	source := strings.NewReplacer(
		"JossHttpWorkers", "ProbeWorkers", "JossHttpPeer", "ProbePeer",
		"private int $lock", "private mixed $lock",
		"fn_Mutex_new()", "make_chan(1)",
		"fn_Mutex_lock($this->lock)", "send($this->lock,true)",
		"fn_Mutex_unlock($this->lock)", "recv($this->lock)",
		"private func idle", "public func idle",
		"private mixed $pending", "public mixed $pending",
		"defer joss_http_clear_context()", "",
		"__joss_memory_under_pressure()", "false",
	).Replace("private class JossHttpWorkers {" + policy)
	runTLSProbe(t, t.TempDir(), "", source+`private class ProbePeer {
    public mixed $inbox
    public mixed $ack
    public func Init(mixed $q, mixed $out): void {
        $this->inbox = $q
        $this->ack = $out
    }
    public func serve(mixed $handler, bool $buffered): void {
        send($this->ack,true)
        recv($this->inbox)
    }
    public func dispose(): void { throw "unexpected disposal" }
}
private func ready(ProbeWorkers $p, int $count): void {
    int $tries = 0
    while ((!$p->idle() || Memory::gcStats()["active_threads"] != $count) && $tries < 2000) {
        usleep(1000)
        $tries++
    }
    guard ($tries < 2000) : { throw "worker count " . strval(Memory::gcStats()["active_threads"]) }
}
var $q = make_chan(4)
var $ack = make_chan(4)
var $pool = new ProbeWorkers(2,4)
var $peer = new ProbePeer($q,$ack)
int $round = 0
while ($round < 32) {
    int $i = 0
    while ($i < 4) {
        $pool->dispatch($peer,null,false)
        $i++
    }
    while ($i > 0) {
        recv($ack)
        $i--
    }
    $pool->trim(0,true)
    guard (Memory::gcStats()["active_threads"] == 4) : { throw "trimmed busy" }
    while ($i < 4) {
        send($q,true)
        $i++
    }
    ready($pool,4)
    $pool->trim(0,false)
    $pool->trim(29999999999,false)
    ready($pool,4)
    $pool->trim(30000000000,false)
    // Dispatch immediately while the retirement signal may still be queued.
    $pool->dispatch($peer,null,false)
    recv($ack)
    send($q,true)
    ready($pool,3)
    $pool->trim(0,true)
    ready($pool,2)
    $pool->trim(0,true)
    ready($pool,1)
    $pool->trim(0,true)
    ready($pool,1)
    $round++
}
send($pool->pending,null)
ready($pool,0)
print("RETIRE_OK")


`, "RETIRE_OK")
}
