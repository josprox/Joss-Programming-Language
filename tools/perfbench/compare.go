package main

import "math"

// Lower is better for every metric below. Compute dispersion separately for
// each binary so a noisy control does not produce a spurious improvement.
type comparison struct {
	Metric, Decision                                                            string
	ReferenceMedian, CandidateMedian, ReferenceMAD, CandidateMAD, ChangePercent float64
}

func compare(samples []sample) []comparison {
	var results []comparison
	for _, metric := range []struct {
		name     string
		optional bool
		get      func(sample) float64
	}{
		{"ScalarMS", false, func(s sample) float64 { return s.ScalarMS }},
		{"IndexedMS", false, func(s sample) float64 { return s.IndexedMS }},
		{"ProcessMS", false, func(s sample) float64 { return s.ProcessMS }},
		{"RSSAfterBytes", false, func(s sample) float64 { return float64(s.RSSAfterBytes) }},
		{"PeakRSSBytes", true, func(s sample) float64 { return float64(s.PeakRSSBytes) }},
	} {
		var before, after []float64
		missing := false
		for _, s := range samples {
			if s.Round < 1 {
				continue
			}
			v := metric.get(s)
			switch s.Language {
			case "Reference":
				if metric.optional && v <= 0 {
					missing = true
					continue
				}
				before = append(before, v)
			case "Joss":
				if metric.optional && v <= 0 {
					missing = true
					continue
				}
				after = append(after, v)
			}
		}
		if metric.optional && (missing || len(before) == 0 || len(after) == 0) {
			continue
		}
		c := comparison{Metric: metric.name, Decision: "within tolerance"}
		c.ReferenceMedian, c.ReferenceMAD = distribution(before)
		c.CandidateMedian, c.CandidateMAD = distribution(after)
		delta := c.CandidateMedian - c.ReferenceMedian
		c.ChangePercent = 100 * delta / c.ReferenceMedian
		switch {
		case math.Abs(delta) <= 2*max(c.ReferenceMAD, c.CandidateMAD):
			if math.Abs(c.ChangePercent) > 3 {
				c.Decision = "repeat (noise)"
			}
		case c.ChangePercent > 3:
			c.Decision = "regression"
		case c.ChangePercent <= -5:
			c.Decision = "improvement"
		}
		results = append(results, c)
	}
	return results
}
