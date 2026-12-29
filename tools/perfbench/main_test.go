package main

import (
	"math"
	"os"
	"runtime"
	"testing"
)

func TestExpected(t *testing.T) {
	for _, tc := range []struct {
		seed, n     int
		first, last int64
	}{
		{1, 1, 48271, 48271 + 3215},
		{101, 3000000, 806449667, 339882856},
	} {
		a, b := expected(tc.seed, tc.n)
		if a != tc.first || b != tc.last {
			t.Errorf("seed %d n %d: %d %d", tc.seed, tc.n, a, b)
		}
	}
}

func TestParseRequiresCompleteCorrectWork(t *testing.T) {
	base := sample{Scalar: 17, Indexed: 29, PeakRSSBytes: 8192}
	got, err := parse([]byte("17\r\n29\r\n0.25\n0.13\n4096\n"), base, true)
	if err != nil || got.ScalarMS != 250 || got.IndexedMS != 130 || got.RSSAfterBytes != 4096 || got.PeakRSSBytes != 8192 {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := parse([]byte("17 29 0.25 0.13"), base, false); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{"", "17 29", "17 29 1 1", "0 29 1 1 15", "17 28 1 1 15", "17 29 0 1 12", "17 29 1 -1 12", "17 29 NaN 1 12", "17 29 1 +Inf 12", "17 29 1 2 0", "17 29 1 2 15 warning"} {
		if _, err := parse([]byte(out), base, true); err == nil {
			t.Errorf("accepted %q", out)
		}
	}
}

func TestMedianAndDispersion(t *testing.T) {
	v := []float64{10, 1, 3, 2}
	if stats(v) != "2.500 (MAD 1.000)" || v[0] != 10 || median(v[1:]) != 2 {
		t.Fatal("incorrect statistics or samples reordered")
	}
}

func TestComparisonIgnoresWarmupAndRejectsNoise(t *testing.T) {
	samples := []sample{{Language: "Joss", Round: 0, ScalarMS: 99999}, {Language: "Go", Round: 1, ScalarMS: 10}}
	for i, indexed := range []float64{90, 110, 130} {
		samples = append(samples,
			sample{Language: "Reference", Round: i + 1, ScalarMS: 100, IndexedMS: 100, ProcessMS: 300, RSSAfterBytes: 1000},
			sample{Language: "Joss", Round: i + 1, ScalarMS: 95, IndexedMS: indexed, ProcessMS: 312, RSSAfterBytes: 1030})
	}
	results := compare(samples)
	if len(results) != 4 {
		t.Fatalf("got %d comparisons without PeakRSSBytes, want 4: %+v", len(results), results)
	}
	for i, want := range []string{"improvement", "repeat (noise)", "regression", "within tolerance"} {
		if results[i].Decision != want {
			t.Errorf("%+v want %s", results[i], want)
		}
	}
	if err := run("", 3000000, true); err == nil {
		t.Fatal("accepted a gate without a control")
	}
}

func TestComparisonPeakRSSBytesOptional(t *testing.T) {
	// Missing on one side -> skipped (4 metrics).
	partial := []sample{
		{Language: "Reference", Round: 1, ScalarMS: 10, IndexedMS: 10, ProcessMS: 20, RSSAfterBytes: 1000, PeakRSSBytes: 2000},
		{Language: "Joss", Round: 1, ScalarMS: 10, IndexedMS: 10, ProcessMS: 20, RSSAfterBytes: 1000, PeakRSSBytes: 0},
	}
	if got := compare(partial); len(got) != 4 {
		t.Fatalf("partial PeakRSSBytes produced %d metrics, want 4: %+v", len(got), got)
	}

	// Present and positive on both sides -> included as 5th metric.
	full := []sample{
		{Language: "Reference", Round: 0, ScalarMS: 10, IndexedMS: 10, ProcessMS: 20, RSSAfterBytes: 1000, PeakRSSBytes: 999999},
		{Language: "Reference", Round: 1, ScalarMS: 10, IndexedMS: 10, ProcessMS: 20, RSSAfterBytes: 1000, PeakRSSBytes: 2000},
		{Language: "Joss", Round: 1, ScalarMS: 10, IndexedMS: 10, ProcessMS: 20, RSSAfterBytes: 1000, PeakRSSBytes: 2200},
	}
	got := compare(full)
	if len(got) != 5 || got[4].Metric != "PeakRSSBytes" || got[4].Decision != "regression" {
		t.Fatalf("full PeakRSSBytes got %+v", got)
	}
}

func TestComputeRatios(t *testing.T) {
	samples := []sample{
		// Warmup must be ignored.
		{Language: "Joss", Round: 0, ScalarMS: 9999, IndexedMS: 9999, ProcessMS: 9999, PeakRSSBytes: 99999},
		{Language: "Go", Round: 1, ScalarMS: 10, IndexedMS: 20, ProcessMS: 30, PeakRSSBytes: 4000},
		{Language: "Go", Round: 2, ScalarMS: 12, IndexedMS: 22, ProcessMS: 34, PeakRSSBytes: 4200},
		{Language: "C", Round: 1, ScalarMS: 5, IndexedMS: 10, ProcessMS: 15, PeakRSSBytes: 0},
		{Language: "C", Round: 2, ScalarMS: 5, IndexedMS: 10, ProcessMS: 15, PeakRSSBytes: 0},
		{Language: "Joss", Round: 1, ScalarMS: 20, IndexedMS: 40, ProcessMS: 60, PeakRSSBytes: 8000},
		{Language: "Joss", Round: 2, ScalarMS: 24, IndexedMS: 44, ProcessMS: 68, PeakRSSBytes: 8400},
	}
	ratios := computeRatios(samples, []string{"Go", "Rust", "C"})
	if len(ratios) != 2 {
		t.Fatalf("got %d ratios (Rust missing), want 2: %+v", len(ratios), ratios)
	}
	approx := func(got, want float64) bool { return math.Abs(got-want) < 1e-9 }
	if ratios[0].Control != "Go" || !approx(ratios[0].ScalarMSRatio, 2) || !approx(ratios[0].IndexedMSRatio, 2) || !approx(ratios[0].ProcessMSRatio, 2) || !approx(ratios[0].PeakRSSRatio, 2) {
		t.Fatalf("unexpected Go ratio: %+v", ratios[0])
	}
	if ratios[1].Control != "C" || !approx(ratios[1].ScalarMSRatio, 4.4) || !approx(ratios[1].IndexedMSRatio, 4.2) || !approx(ratios[1].ProcessMSRatio, 64.0/15.0) || ratios[1].PeakRSSRatio != 0 {
		t.Fatalf("unexpected C ratio: %+v", ratios[1])
	}
	if got := computeRatios(samples[:1], []string{"Go"}); len(got) != 0 {
		t.Fatalf("expected nil ratios when Joss has only warmup samples, got %+v", got)
	}
}

func TestCommandWithUsageCapturesPeakRSS(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	_, _, peakRSS, err := commandWithUsage("", nil, exe, "-test.run=^$")
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "darwin" && peakRSS <= 0 {
		t.Fatalf("expected positive PeakRSSBytes on %s, got %d", runtime.GOOS, peakRSS)
	}
	if (runtime.GOOS == "linux" || runtime.GOOS == "windows") && peakRSS != 0 {
		t.Fatalf("expected 0 PeakRSSBytes on %s, got %d", runtime.GOOS, peakRSS)
	}
}
