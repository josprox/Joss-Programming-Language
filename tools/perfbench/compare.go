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
		name string
		get  func(sample) float64
	}{
		{"ScalarMS", func(s sample) float64 { return s.ScalarMS }},
		{"IndexedMS", func(s sample) float64 { return s.IndexedMS }},
		{"ProcessMS", func(s sample) float64 { return s.ProcessMS }},
		{"RSSAfterBytes", func(s sample) float64 { return float64(s.RSSAfterBytes) }},
	} {
		var before, after []float64
		for _, s := range samples {
			if s.Round < 1 {
				continue
			}
			switch s.Language {
			case "Reference":
				before = append(before, metric.get(s))
			case "Joss":
				after = append(after, metric.get(s))
			}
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
