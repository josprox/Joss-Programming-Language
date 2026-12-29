package main

import "testing"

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
	base := sample{Scalar: 17, Indexed: 29}
	got, err := parse([]byte("17\r\n29\r\n0.25\n0.13\n4096\n"), base, true)
	if err != nil || got.ScalarMS != 250 || got.IndexedMS != 130 || got.RSSAfterBytes != 4096 {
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
	for i, want := range []string{"improvement", "repeat (noise)", "regression", "within tolerance"} {
		if results[i].Decision != want {
			t.Errorf("%+v want %s", results[i], want)
		}
	}
	if err := run("", 3000000, true); err == nil {
		t.Fatal("accepted a gate without a control")
	}
}
