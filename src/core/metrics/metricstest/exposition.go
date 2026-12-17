// Package metricstest checks the Prometheus text 0.0.4 subset both servers write.
// It is test support only and deliberately independent of the registry and its encoder.
package metricstest

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// CheckExposition reads a whole scrape, including families without observations.
// See https://prometheus.io/docs/instrumenting/exposition_formats/ (Prometheus Text Format).
func CheckExposition(t *testing.T, body string) {
	t.Helper()
	if problem := parse(body); problem != "" {
		t.Errorf("invalid Prometheus exposition: %s", problem)
	}
}

const decimal = `-?[0-9]+(?:\.[0-9]+)?(?:e[+-][0-9]+)?`

var (
	bucketBound = regexp.MustCompile(`^(?:` + decimal + `|\+Inf)$`)
	helpLine    = regexp.MustCompile(`^# HELP ([a-zA-Z_:][a-zA-Z0-9_:]*) (?:[^\\]|\\[\\n])+$`)
	sampleLine  = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.+)\})? (NaN|[+-]Inf|` + decimal + `)$`)
	labelPair   = regexp.MustCompile(`^([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\[\\n"])*)"`)
)

// Each group begins with HELP and TYPE. The writer never emits timestamps,
// quoted names, other metric types or free-standing comments.
func parse(body string) string {
	if !utf8.ValidString(body) || !strings.HasSuffix(body, "\n") {
		return "expected UTF-8 with a final line feed"
	}
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	reserved := map[string]bool{}
	for len(lines) > 0 {
		help := helpLine.FindStringSubmatch(lines[0])
		if help == nil || len(lines) < 2 {
			return fmt.Sprintf("expected HELP and TYPE at %q", lines[0])
		}
		name := help[1]
		kind, ok := strings.CutPrefix(lines[1], "# TYPE "+name+" ")
		if !ok || (kind != "counter" && kind != "gauge" && kind != "histogram") {
			return fmt.Sprintf("invalid TYPE for %s: %q", name, lines[1])
		}
		names := []string{name}
		if kind == "histogram" {
			names = append(names, name+"_bucket", name+"_sum", name+"_count")
		}
		for _, n := range names {
			if reserved[n] {
				return "repeated metric name: " + n
			}
			reserved[n] = true
		}

		lines = lines[2:]
		seen := map[string]bool{}
		for len(lines) > 0 && !strings.HasPrefix(lines[0], "# HELP ") {
			s, valid := readSample(lines[0], kind == "histogram")
			if !valid || seen[s.labels] {
				return fmt.Sprintf("invalid or repeated series for %s: %q", name, lines[0])
			}
			seen[s.labels] = true
			if kind == "histogram" {
				n := histogramLength(name, s, lines)
				if n == 0 {
					return fmt.Sprintf("invalid histogram for %s starting at %q", name, lines[0])
				}
				lines = lines[n:]
			} else {
				if s.name != name {
					return fmt.Sprintf("unexpected sample for %s: %q", name, lines[0])
				}
				lines = lines[1:]
			}
		}
	}
	return ""
}

type sample struct {
	name, labels, value, bound string
}

func readSample(line string, histogram bool) (sample, bool) {
	m := sampleLine.FindStringSubmatch(line)
	if m == nil {
		return sample{}, false
	}
	if _, err := strconv.ParseFloat(m[3], 64); err != nil {
		return sample{}, false
	}
	seen := map[string]bool{}
	var pairs []string
	var bound string
	for rest := m[2]; rest != ""; {
		pair := labelPair.FindStringSubmatch(rest)
		if pair == nil || seen[pair[1]] || strings.HasPrefix(pair[1], "__") {
			return sample{}, false
		}
		seen[pair[1]] = true
		rest = rest[len(pair[0]):]
		if histogram && pair[1] == "le" {
			if rest != "" || !bucketBound.MatchString(pair[2]) {
				return sample{}, false
			}
			bound = pair[2]
		} else {
			pairs = append(pairs, pair[0])
		}
		if rest != "" {
			var ok bool
			if rest, ok = strings.CutPrefix(rest, ","); !ok || rest == "" {
				return sample{}, false
			}
		}
	}
	// A literal LF cannot occur inside a label. The permitted escapes have a
	// unique spelling, so sorting the pairs gives an order-independent key.
	slices.Sort(pairs)
	return sample{m[1], strings.Join(pairs, "\n"), m[3], bound}, true
}

// histogramLength consumes one contiguous series, returning zero on malformed
// buckets or a missing or inconsistent sum/count pair.
func histogramLength(name string, first sample, lines []string) int {
	previous := math.Inf(-1)
	var cumulative uint64
	bucket := first
	for i := 0; i+2 < len(lines); i++ {
		if bucket.name != name+"_bucket" || bucket.labels != first.labels {
			return 0
		}
		upper, err := strconv.ParseFloat(bucket.bound, 64)
		if err != nil || upper <= previous {
			return 0
		}
		count, err := strconv.ParseUint(bucket.value, 10, 64)
		if err != nil || count < cumulative {
			return 0
		}
		if bucket.bound == "+Inf" {
			if i == 0 { // The registry requires at least one finite bucket.
				return 0
			}
			sum, ok := readSample(lines[i+1], true)
			if !ok || sum.name != name+"_sum" || sum.labels != first.labels || sum.bound != "" {
				return 0
			}
			total, ok := readSample(lines[i+2], true)
			if !ok || total.name != name+"_count" || total.labels != first.labels || total.bound != "" || total.value != bucket.value {
				return 0
			}
			return i + 3
		}
		previous, cumulative = upper, count
		var ok bool
		bucket, ok = readSample(lines[i+1], true)
		if !ok {
			return 0
		}
	}
	return 0
}
