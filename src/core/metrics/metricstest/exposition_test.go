package metricstest

import "testing"

func TestParse_RefusesMalformedOrUnsupportedExposition(t *testing.T) {
	const (
		header    = "# HELP x Value.\n# TYPE x gauge\n"
		gauge     = header + "x 1\n"
		histogram = "# HELP review_seconds Duration.\n# TYPE review_seconds histogram\n"
		bucket    = "review_seconds_bucket{le=\"1\"} 1\n"
		infinity  = "review_seconds_bucket{le=\"+Inf\"} 2\n"
		totals    = "review_seconds_sum 3\nreview_seconds_count 2\n"
		duration  = histogram + bucket + infinity + totals
	)
	// Each malformed example changes a valid group. In particular, both
	// review_seconds_count and the invalid label byte reproduce #702 group 8.
	for _, valid := range []string{gauge, duration} {
		if problem := parse(valid); problem != "" {
			t.Fatal(problem)
		}
	}
	for _, tc := range []struct {
		name, body string
	}{
		{"missing final LF", header + "x 1"},
		{"second HELP", "# HELP x Other.\n" + gauge},
		{"second TYPE", header + "# TYPE x gauge\nx 1\n"},
		{"late TYPE", "# HELP x Value.\nx 1\n# TYPE x gauge\n"},
		{"split group", gauge + "# HELP y Other.\n# TYPE y gauge\ny 1\nx 2\n"},
		{"duplicate series", header + "x{a=\"1\",b=\"2\"} 1\nx{b=\"2\",a=\"1\"} 2\n"},
		{"duplicate label", header + "x{a=\"1\",a=\"2\"} 1\n"},
		{"histogram count reused", duration + "# HELP review_seconds_count Other.\n# TYPE review_seconds_count gauge\nreview_seconds_count 0\n"},
		{"invalid label byte", header + "x{a=\"\xff\"} 1\n"},
		{"invalid HELP byte", "# HELP x \xff\n# TYPE x gauge\nx 1\n"},
		{"escaped quote in HELP", "# HELP x \\\"\n# TYPE x gauge\nx 1\n"},
		{"unsupported label escape", header + "x{a=\"\\t\"} 1\n"},
		{"no finite bucket", histogram + infinity + totals},
		{"hexadecimal bound", histogram + "review_seconds_bucket{le=\"0x1p0\"} 1\n" + infinity + totals},
		{"missing infinity", histogram + bucket + totals},
		{"count mismatch", histogram + bucket + "review_seconds_bucket{le=\"+Inf\"} 1\n" + totals},
		{"descending bounds", histogram + "review_seconds_bucket{le=\"2\"} 0\n" + bucket + infinity + totals},
		{"decreasing counts", histogram + bucket + "review_seconds_bucket{le=\"2\"} 0\n" + infinity + totals},
		{"mismatched labels", histogram + bucket + "review_seconds_bucket{a=\"b\",le=\"+Inf\"} 2\n" + totals},
		{"timestamp", header + "x 1 1234\n"},
		{"summary", "# HELP x Value.\n# TYPE x summary\n"},
		{"quoted name", "# HELP \"x\" Value.\n# TYPE \"x\" gauge\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if parse(tc.body) == "" {
				t.Errorf("accepted invalid exposition %q", tc.body)
			}
		})
	}
}
