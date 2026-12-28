package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type httpWaveReport struct {
	Mode       string `json:"mode"`
	Wave       int    `json:"wave"`
	Requests   int    `json:"requests"`
	OK         int64  `json:"ok"`
	Errors     int64  `json:"errors"`
	DurationMs int64  `json:"duration_ms"`
}

func main() {
	urlFlag := flag.String("url", "", "Target HTTP server URL to soak in waves (optional)")
	jossCLI := flag.String("joss-cli", "", "Path to joss or joss.exe (optional)")
	target := flag.String("target", "", "Build target for joss build (e.g. windows-amd64, linux-amd64, linux-arm64)")
	waves := flag.Int("waves", 4, "Number of soak waves")
	reqsPerWave := flag.Int("reqs-per-wave", 250, "Requests/iterations per wave")
	concurrency := flag.Int("concurrency", 8, "Concurrent workers for HTTP soak")
	idleMs := flag.Int("idle-ms", 800, "Idle wait between waves in milliseconds")
	outPath := flag.String("out", "", "Optional output path to only compile the Joss workload binary")
	flag.Parse()

	if *waves <= 0 {
		*waves = 1
	}
	if *reqsPerWave <= 0 {
		*reqsPerWave = 1
	}
	if *concurrency <= 0 {
		*concurrency = 1
	}
	if *idleMs < 0 {
		*idleMs = 0
	}

	if strings.TrimSpace(*urlFlag) != "" {
		if err := runHTTPSoak(*urlFlag, *waves, *reqsPerWave, *concurrency, *idleMs); err != nil {
			fmt.Fprintf(os.Stderr, "SOAK_FAIL: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("SOAK_OK")
		return
	}

	if err := runWorkloadMode(*jossCLI, *target, *outPath, *waves, *reqsPerWave, *idleMs); err != nil {
		fmt.Fprintf(os.Stderr, "SOAK_FAIL: %v\n", err)
		os.Exit(1)
	}
}

func runHTTPSoak(targetURL string, waves, reqsPerWave, concurrency, idleMs int) error {
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        concurrency * 2,
			MaxIdleConnsPerHost: concurrency * 2,
		},
	}

	var totalErrors int64
	for w := 1; w <= waves; w++ {
		start := time.Now()
		var okCount, errCount int64
		jobs := make(chan int, reqsPerWave)
		var wg sync.WaitGroup

		for c := 0; c < concurrency; c++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range jobs {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
					if err != nil {
						atomic.AddInt64(&errCount, 1)
						cancel()
						continue
					}
					resp, err := client.Do(req)
					if err != nil {
						atomic.AddInt64(&errCount, 1)
						cancel()
						continue
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					cancel()
					if resp.StatusCode >= 200 && resp.StatusCode < 400 {
						atomic.AddInt64(&okCount, 1)
					} else {
						atomic.AddInt64(&errCount, 1)
					}
				}
			}()
		}

		for i := 0; i < reqsPerWave; i++ {
			jobs <- i
		}
		close(jobs)
		wg.Wait()

		totalErrors += errCount
		rep := httpWaveReport{
			Mode:       "http",
			Wave:       w,
			Requests:   reqsPerWave,
			OK:         okCount,
			Errors:     errCount,
			DurationMs: time.Since(start).Milliseconds(),
		}
		line, _ := json.Marshal(rep)
		fmt.Println(string(line))

		if w < waves && idleMs > 0 {
			time.Sleep(time.Duration(idleMs) * time.Millisecond)
		}
	}

	if totalErrors > 0 {
		return fmt.Errorf("http soak encountered %d errors", totalErrors)
	}
	return nil
}

func runWorkloadMode(jossCLI, target, outPath string, waves, reqsPerWave, idleMs int) error {
	src := generateWorkloadSource(waves, reqsPerWave, idleMs)

	tmpDir, err := os.MkdirTemp("", "joss-memsoak-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	if outPath != "" {
		defer os.RemoveAll(tmpDir)
	} else {
		defer os.RemoveAll(tmpDir)
	}

	srcPath := filepath.Join(tmpDir, "memsoak_workload.joss")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		return fmt.Errorf("write workload source: %w", err)
	}

	if strings.TrimSpace(jossCLI) == "" {
		if found, err := exec.LookPath("joss"); err == nil {
			jossCLI = found
		}
	}

	if strings.TrimSpace(outPath) != "" {
		if strings.TrimSpace(jossCLI) == "" {
			return fmt.Errorf("--joss-cli is required when --out is specified")
		}
		absOut, err := filepath.Abs(outPath)
		if err != nil {
			return fmt.Errorf("resolve --out: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
			return fmt.Errorf("mkdir for --out: %w", err)
		}
		args := []string{"build", srcPath}
		if strings.TrimSpace(target) != "" {
			args = append(args, "--target", target)
		}
		args = append(args, "-o", absOut)
		cmd := exec.Command(jossCLI, args...)
		var outBuf bytes.Buffer
		cmd.Stdout = os.Stdout
		cmd.Stderr = &outBuf
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("joss build failed: %w\n%s", err, outBuf.String())
		}
		fmt.Printf("BUILT %s\n", absOut)
		return nil
	}

	if strings.TrimSpace(jossCLI) == "" {
		return fmt.Errorf("no --url and no --joss-cli provided (joss not found in PATH)")
	}

	binPath := filepath.Join(tmpDir, "memsoak_workload")
	args := []string{"build", srcPath}
	if strings.TrimSpace(target) != "" {
		args = append(args, "--target", target)
	}
	args = append(args, "-o", binPath)
	buildCmd := exec.Command(jossCLI, args...)
	buildCmd.Stdout = os.Stdout
	buildCmd.Stderr = os.Stderr
	if err := buildCmd.Run(); err != nil {
		return fmt.Errorf("joss build failed: %w", err)
	}

	runCmd := exec.Command(binPath)
	runCmd.Stdout = os.Stdout
	runCmd.Stderr = os.Stderr
	if err := runCmd.Run(); err != nil {
		return fmt.Errorf("workload execution failed: %w", err)
	}
	return nil
}

func generateWorkloadSource(waves, reqsPerWave, idleMs int) string {
	var b strings.Builder
	b.WriteString("// Generated by tools/memsoak\n")
	b.WriteString(fmt.Sprintf("int $waves = %d\n", waves))
	b.WriteString(fmt.Sprintf("int $reqsPerWave = %d\n", reqsPerWave))
	b.WriteString(fmt.Sprintf("int $idleMs = %d\n", idleMs))
	b.WriteString("bool $allOk = true\n")
	b.WriteString("int $w = 0\n\n")
	b.WriteString("while ($w < $waves) {\n")
	b.WriteString("    int $waveNum = $w + 1\n")
	b.WriteString("    int $i = 0\n")
	b.WriteString("    while ($i < $reqsPerWave) {\n")
	b.WriteString("        __joss_http_request_begin()\n")
	b.WriteString("        string $payload = \"memsoak-wave-\" . strval($waveNum) . \"-req-\" . strval($i)\n")
	b.WriteString("        string $encoded = json_encode({\"wave\": $waveNum, \"req\": $i, \"payload\": $payload})\n")
	b.WriteString("        mixed $decoded = json_decode($encoded)\n")
	b.WriteString("        own<JossBuffer> $buf = new JossBuffer(256)\n")
	b.WriteString("        $buf->appendString($encoded)\n")
	b.WriteString("        string $key = \"soak:\" . strval($waveNum) . \":\" . strval($i)\n")
	b.WriteString("        Cache::put($key, $encoded, 30)\n")
	b.WriteString("        mixed $cached = Cache::get($key)\n")
	b.WriteString("        Cache::forget($key)\n")
	b.WriteString("        __joss_http_request_end()\n")
	b.WriteString("        $i = $i + 1\n")
	b.WriteString("    }\n\n")
	b.WriteString("    ($waveNum < $waves && $idleMs > 0) ? {\n")
	b.WriteString("        usleep($idleMs * 1000)\n")
	b.WriteString("    }\n\n")
	b.WriteString("    __joss_memory_collect_if_due()\n")
	b.WriteString("    map<string, int> $stats = Memory::gcStats()\n")
	b.WriteString("    int $rss = Memory::rss()\n")
	b.WriteString("    bool $ok = __joss_memory_check_integrity()\n")
	b.WriteString("    int $bytesReserved = $stats[\"bytes_reserved\"]\n")
	b.WriteString("    int $bytesReusable = $stats[\"bytes_reusable\"]\n")
	b.WriteString("    int $bytesReleased = $stats[\"bytes_released\"]\n")
	b.WriteString("    int $slabsReleased = $stats[\"slabs_released\"]\n")
	b.WriteString("    int $objectsLive = $stats[\"objects_live\"]\n")
	b.WriteString("    int $bytesLive = $stats[\"bytes_live\"]\n")
	b.WriteString("    (!$ok || $slabsReleased < 0) ? {\n")
	b.WriteString("        $allOk = false\n")
	b.WriteString("    }\n")
	b.WriteString("    string $report = json_encode({\n")
	b.WriteString("        \"mode\": \"workload\",\n")
	b.WriteString("        \"wave\": $waveNum,\n")
	b.WriteString("        \"bytes_reserved\": $bytesReserved,\n")
	b.WriteString("        \"bytes_reusable\": $bytesReusable,\n")
	b.WriteString("        \"bytes_released\": $bytesReleased,\n")
	b.WriteString("        \"slabs_released\": $slabsReleased,\n")
	b.WriteString("        \"objects_live\": $objectsLive,\n")
	b.WriteString("        \"bytes_live\": $bytesLive,\n")
	b.WriteString("        \"rss\": $rss,\n")
	b.WriteString("        \"integrity\": $ok\n")
	b.WriteString("    })\n")
	b.WriteString("    print($report)\n")
	b.WriteString("    $w = $w + 1\n")
	b.WriteString("}\n\n")
	b.WriteString("($allOk) ? {\n")
	b.WriteString("    print(\"SOAK_OK\")\n")
	b.WriteString("} : {\n")
	b.WriteString("    print(\"SOAK_FAIL\")\n")
	b.WriteString("}\n")
	return b.String()
}
