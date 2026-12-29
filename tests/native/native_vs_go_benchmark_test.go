package native_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jossecurity/joss/pkg/analyzer"
	backend "github.com/jossecurity/joss/pkg/backend/native"
	core "github.com/jossecurity/joss/pkg/core"
	"github.com/jossecurity/joss/pkg/ir"
	"github.com/jossecurity/joss/pkg/parser"
)

func readProcessRSSKB(pid int) int64 {
	rssKB, _ := readProcessMemoryKB(pid)
	return rssKB
}

func readProcessMemoryKB(pid int) (rssKB, peakKB int64) {
	rssKB, peakKB = -1, -1
	if runtime.GOOS != "linux" {
		return rssKB, peakKB
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return rssKB, peakKB
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			_, _ = fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(line, "VmRSS:")), "%d", &rssKB)
		} else if strings.HasPrefix(line, "VmHWM:") {
			_, _ = fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(line, "VmHWM:")), "%d", &peakKB)
		}
		if rssKB >= 0 && peakKB >= 0 {
			break
		}
	}
	return rssKB, peakKB
}

func TestBenchmark_NativeVsGo_ComputeAndWeb(t *testing.T) {

	t.Run("Compute_Fib28", func(t *testing.T) {
		source := `
public func fib(int $n): int {
	($n <= 1) ? {
		return $n;
	}
	return fib($n - 1) + fib($n - 2);
}

print(fib(28));
`
		// Reference interpreter only. Compiled Go is measured in tools/perfbench.
		p := parser.NewParser(parser.NewLexer(source))
		prog := p.ParseProgram()
		if len(p.Errors()) != 0 {
			t.Fatal(p.Errors())
		}
		units := []analyzer.SourceUnit{{Path: "fib28.joss", Program: prog}}
		prep := analyzer.PrepareProgram(units, core.BuildAnalysisEnvironment())
		if prep.HasErrors() {
			t.Fatalf("analysis errors: %v", prep.Diagnostics)
		}

		tGo0 := time.Now()
		var goOut bytes.Buffer
		rt := core.NewRuntime()
		rt.Out = &goOut
		rt.ExecutePrepared(prep)
		rt.Free()
		goDur := time.Since(tGo0)

		// 2. Lower to IR
		irProg, err := ir.NewLowerer(prep, nil).LowerProgram("fib28")
		if err != nil {
			t.Fatalf("lowering failed: %v", err)
		}
		if err := ir.NewVerifier().Verify(irProg); err != nil {
			t.Fatalf("verify failed: %v", err)
		}

		tmpDir := t.TempDir()
		nativeExe := filepath.Join(tmpDir, "fib28_native")
		autoExe := filepath.Join(tmpDir, "fib28_auto")

		resNative, err := backend.BuildProgram(irProg, backend.BuildOptions{
			Target:     backend.Target{OS: runtime.GOOS, Arch: runtime.GOARCH},
			Backend:    backend.BackendNative,
			OutputPath: nativeExe,
		})
		if err != nil {
			t.Fatalf("BackendNative build failed: %v", err)
		}

		resAuto, err := backend.BuildProgram(irProg, backend.BuildOptions{
			Target:     backend.Target{OS: runtime.GOOS, Arch: runtime.GOARCH},
			Backend:    backend.BackendAuto,
			OutputPath: autoExe,
		})
		if err != nil {
			t.Fatalf("BackendAuto build failed: %v", err)
		}

		tNat0 := time.Now()
		outNat, err := exec.Command(nativeExe).CombinedOutput()
		natDur := time.Since(tNat0)
		if err != nil {
			t.Fatalf("native exec failed: %v", err)
		}

		tAuto0 := time.Now()
		outAuto, err := exec.Command(autoExe).CombinedOutput()
		autoDur := time.Since(tAuto0)
		if err != nil {
			t.Fatalf("llvm exec failed: %v", err)
		}

		want := "317811"
		compareHistorical(t, source, want)
		if strings.TrimSpace(goOut.String()) != want || strings.TrimSpace(string(outNat)) != want || strings.TrimSpace(string(outAuto)) != want {
			t.Fatalf("mismatch: go=%q native=%q auto=%q", goOut.String(), string(outNat), string(outAuto))
		}

		t.Logf("[Compute fib(28)] Go Interpreter: exec=%v", goDur)
		t.Logf("[Compute fib(28)] Native Integrated: exec=%v, size=%d bytes", natDur, resNative.ExecutableSize)
		t.Logf("[Compute fib(28)] BackendAuto: exec=%v, size=%d bytes", autoDur, resAuto.ExecutableSize)
	})

	t.Run("WebApp_TutorialWeb_NativeServer", func(t *testing.T) {
		origWd, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		repoRoot := filepath.Clean(filepath.Join(origWd, "..", ".."))
		webDir := filepath.Join(repoRoot, "ejemplos", "tutorial-web")
		tmpDir := t.TempDir()
		var metricsCLI string
		if os.Getenv("JOSS_PERF_HTTP_PROFILE") == "1" {
			metricsCLI = wbBuildJossCLI(t)
		}

		// Build Native AOT Web App binary (BackendAuto, zero Go runtime)
		if err := os.Chdir(webDir); err != nil {
			t.Fatal(err)
		}
		defer os.Chdir(origWd)

		start := time.Now()
		units, parseDiags := analyzer.LoadProject("main.joss", "app")
		if len(parseDiags) > 0 {
			t.Fatalf("parse diags: %v", parseDiags)
		}
		loaded := time.Now()
		report := core.AnalyzeSourceUnits(units)
		if report.HasErrors() {
			t.Fatalf("analysis errors: %v", report.Diagnostics)
		}
		reach := analyzer.BuildReachabilityGraph(report.Prepared, analyzer.ReachabilityOptions{
			Entrypoint: "main.joss",
			RouteFiles: []string{"routes.joss", "api.joss"},
		})
		analyzed := time.Now()
		irProg, err := ir.LowerAndVerify(report.Prepared, "tutorial_web", reach)
		if err != nil {
			t.Fatalf("LowerAndVerify failed: %v", err)
		}

		nativeWebBin := filepath.Join(tmpDir, "tutorial_web_native")
		if runtime.GOOS == "windows" {
			nativeWebBin += ".exe"
		}
		lowered := time.Now()
		resNat, err := backend.BuildProgram(irProg, backend.BuildOptions{
			Target:     backend.Target{OS: runtime.GOOS, Arch: runtime.GOARCH},
			Backend:    backend.BackendAuto,
			OutputPath: nativeWebBin,
		})
		if err != nil {
			t.Fatalf("BuildProgram(BackendAuto) failed: %v", err)
		}

		t.Logf("web compiler ns load=%d analysis_reach=%d lower_verify=%d emit=%d",
			loaded.Sub(start), analyzed.Sub(loaded), lowered.Sub(analyzed), time.Since(lowered))
		numReqs := 50
		if os.Getenv("JOSS_PERF_BASELINE") == "1" {
			numReqs = 1000
		}
		latency := make([]int64, numReqs)
		var metrics bytes.Buffer
		benchServer := func(label, binPath, port string) (coldStart time.Duration, reqTotal time.Duration, rssKB int64, peakRSSKB int64) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, binPath)
			cmd.Dir = webDir
			cmd.Env = append(os.Environ(), "HOST=127.0.0.1", "PORT="+port, "DISABLE_WATCHDOG=true", "APP_ENV=production")
			if metricsCLI != "" {
				cmd.Env = append(cmd.Env, "JOSS_VERBOSE_METRICS=1")
				cmd.Stdout = &metrics
			}
			tStart := time.Now()
			if err := cmd.Start(); err != nil {
				t.Fatalf("%s start failed: %v", label, err)
			}
			defer func() {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()

			addr := "127.0.0.1:" + port
			ready := false
			for i := 0; i < 250; i++ {
				if resp, rerr := httpGetLocal(addr, "/"); rerr == nil && strings.Contains(resp, "HTTP/1.1 200 OK") && strings.Contains(resp, "Bienvenido a") {
					coldStart = time.Since(tStart)
					ready = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !ready {
				t.Fatalf("%s failed to become ready on %s", label, addr)
			}

			bodies := make(map[string]string)
			tReq := time.Now()
			for i := 0; i < numReqs; i++ {
				path := "/"
				if i%2 == 1 {
					path = "/saludo/Joss"
				}
				before := time.Now()
				resp, rerr := httpGetLocal(addr, path)
				latency[i] = time.Since(before).Nanoseconds()
				header, body, ok := strings.Cut(resp, "\r\n\r\n")
				if rerr != nil || !ok || !strings.HasPrefix(header, "HTTP/1.1 200 OK") || !strings.Contains(body, "Joss") || !strings.Contains(body, "</html>") {
					t.Fatalf("%s req %d (%s) failed: err=%v", label, i, path, rerr)
				}
				if prev, seen := bodies[path]; seen && prev != body {
					t.Fatalf("response changed on %s request %d", path, i)
				}
				bodies[path] = body
			}
			reqTotal = time.Since(tReq)
			rssKB, peakRSSKB = readProcessMemoryKB(cmd.Process.Pid)
			return coldStart, reqTotal, rssKB, peakRSSKB
		}

		natCold, natTotal, natRSS, natPeakRSS := benchServer("Native-AOT", nativeWebBin, strconv.Itoa(allocFreePort(t)))
		natRPS := float64(numReqs) / natTotal.Seconds()
		if metricsCLI != "" {
			// Reuse the CLI parser so only aggregates leave the test process.
			report := exec.Command(metricsCLI, "check", "--cpu", "-")
			report.Dir = tmpDir
			report.Stdin = &metrics
			out, err := report.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte("routes=2 skipped=0 ")) {
				t.Fatalf("HTTP metrics: %v %s", err, out)
			}
			t.Logf("HTTP profile (includes readiness request)\n%s", out)
		}

		rss := "unavailable"
		if natRSS >= 0 {
			rss = fmt.Sprintf("%d KiB", natRSS)
		}
		peakRSS := "unavailable"
		if natPeakRSS >= 0 {
			peakRSS = fmt.Sprintf("%d KiB", natPeakRSS)
		}
		t.Logf("web binary=%d cold_ns=%d requests=%d total_ns=%d rps=%.2f RSS=%s PeakRSS(VmHWM)=%s", resNat.ExecutableSize, natCold, numReqs, natTotal, natRPS, rss, peakRSS)
		if numReqs >= 1000 {
			t.Logf("latency_ns=%v", latency)
			slices.Sort(latency)
			t.Logf("web p95_ns=%d", latency[(95*numReqs+99)/100-1])
		}
	})
}

func TestBenchmark_Phase4OptimizerGains(t *testing.T) {
	source := `
struct BenchVec {
    int x,
    int y
}

public func p4Fib(int $n): int {
    ($n <= 1) ? {
        return $n
    }
    return p4Fib($n - 1) + p4Fib($n - 2)
}

public func runBench(): int {
    int $structAcc = 0
    int $i = 0
    while ($i < 100000) {
        BenchVec $v = new BenchVec($i, $i * 4)
        $structAcc = $structAcc + $v->x + $v->y
        $i++
    }

    array<int> $arr = [1, 2, 3, 4, 5, 6, 7, 8]
    int $arrAcc = 0
    int $outer = 0
    while ($outer < 12500) {
        int $j = 0
        while ($j < count($arr)) {
            ($j >= 0 && $j < count($arr)) ? {
                $arrAcc = $arrAcc + $arr[$j]
            }
            $j++
        }
        $outer++
    }

    int $f = p4Fib(28)
    print($structAcc)
    print($arrAcc)
    print($f)
    return 0
}
runBench()
`
	tLower0 := time.Now()
	p := parser.NewParser(parser.NewLexer(source))
	prog := p.ParseProgram()
	if len(p.Errors()) != 0 {
		t.Fatal(p.Errors())
	}
	if len(p.Errors()) > 0 {
		t.Fatalf("parse errors: %v", p.Errors())
	}
	units := []analyzer.SourceUnit{{Path: "phase4_bench.joss", Program: prog}}
	prep := analyzer.PrepareProgram(units, core.BuildAnalysisEnvironment())
	if prep.HasErrors() {
		t.Fatalf("analysis errors: %v", prep.Diagnostics)
	}
	irProg, err := ir.NewLowerer(prep, nil).LowerProgram("phase4_bench")
	if err != nil {
		t.Fatalf("lowering failed: %v", err)
	}
	if err := ir.NewVerifier().Verify(irProg); err != nil {
		t.Fatalf("verify failed: %v", err)
	}

	tmpDir := t.TempDir()
	outExe := filepath.Join(tmpDir, "phase4_bench")
	if runtime.GOOS == "windows" {
		outExe += ".exe"
	}
	res, err := backend.BuildProgram(irProg, backend.BuildOptions{
		Target:     backend.Target{OS: runtime.GOOS, Arch: runtime.GOARCH},
		Backend:    backend.BackendAuto,
		OutputPath: outExe,
	})
	if err != nil {
		t.Fatalf("BuildProgram failed: %v", err)
	}
	compileDur := time.Since(tLower0)

	tRun0 := time.Now()
	out, err := exec.Command(outExe).CombinedOutput()
	runDur := time.Since(tRun0)
	if err != nil {
		t.Fatalf("phase4_bench run failed: %v\n%s", err, string(out))
	}
	got := strings.Join(strings.Fields(string(out)), " ")
	const want = "24999750000 450000 317811"
	compareHistorical(t, source, want)
	if got != want {
		t.Fatalf("phase4_bench output mismatch: got=%q want=%q", got, want)
	}
	t.Logf("[Phase 4 Optimizer Gains] compile=%v, exec=%v, binary=%d bytes", compileDur, runDur, res.ExecutableSize)
}
