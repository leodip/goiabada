// Package metrics is the Prometheus metrics both servers expose: counters, gauges and fixed-bucket
// histograms held in a Registry, the text exposition format 0.0.4 its Handler writes, the HTTP
// middleware recording requests by route, and the build-info and runtime gauges.
//
// It is written here rather than taken from prometheus/client_golang, which adds eight modules and
// about 2.1 MB to the auth server, links expvar for good, and takes any string as a label value
// (#400 decision 2). The last is the one this package exists to refuse: every label is declared with
// the closed set of values it may take, and a value outside the set is recorded as "other", so no
// request, however crafted, can grow a family past the product of its sets. Nothing taken from a
// request or from the database reaches a label without being mapped into a declared set first: no
// user, client identifier, address, path or error description (#400 decision 4).
package metrics

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// other is the value a label records for anything outside its declared set.
const other = "other"

// The three family types this package writes, spelled as the TYPE line spells them.
const (
	typeCounter   = "counter"
	typeGauge     = "gauge"
	typeHistogram = "histogram"
)

// The names Prometheus can read: a metric name may hold a colon, a label name may not, and a label
// name beginning with two underscores is reserved for Prometheus's own.
var (
	metricNamePattern = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelNamePattern  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// Label is one label of a family and the closed set of values it may take, declared with Enum or
// Described when the family is registered.
type Label struct {
	name        string
	description string
	values      func() []string
	// described marks a set the catalog names in words, which therefore needs the words.
	described bool
	// deferred marks a set read when the family is first used rather than when it is registered,
	// which is how a route label reads a router whose routes are added after its middleware.
	deferred bool
}

// Enum declares a label whose values the metrics catalog lists one by one.
func Enum(name string, values ...string) Label {
	declared := slices.Clone(values)
	return Label{name: name, values: func() []string { return declared }}
}

// Described declares a label whose set the metrics catalog names in words rather than listing,
// because it is too long to list, such as the status codes, or is this binary's own, such as its
// version. The description is what the catalog's cell for the label must say.
func Described(name, description string, values ...string) Label {
	declared := slices.Clone(values)
	return Label{name: name, description: description, described: true, values: func() []string { return declared }}
}

// Name is the label's name.
func (l Label) Name() string { return l.name }

// Description is what the catalog says the set is, or "" for a set it lists.
func (l Label) Description() string { return l.description }

// Values is the declared set, in declaration order.
func (l Label) Values() []string { return slices.Clone(l.values()) }

// Family describes one registered family as the metrics catalog check reads it.
type Family struct {
	Name   string
	Type   string
	Help   string
	Labels []Label
}

// Registry holds the families one server exposes. A family is registered once, at startup, and
// recorded in from any goroutine.
type Registry struct {
	mu       sync.Mutex
	families []*family
	owners   map[string]string // family and sample names mapped to the family that reserved them
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{owners: map[string]string{}}
}

// Counter registers a counter: a value that only goes up.
//
// Registration panics on conflicting family or sample names, a name outside Prometheus's
// grammar, a repeated label or value, or a label with no values. Help and label values must
// be nonempty UTF-8. A deferred label set is checked when first resolved.
func (r *Registry) Counter(name, help string, labels ...Label) *Counter {
	return &Counter{r.register(name, help, typeCounter, labels, nil, nil)}
}

// Gauge registers a gauge: a value that is set, or goes up and down.
func (r *Registry) Gauge(name, help string, labels ...Label) *Gauge {
	return &Gauge{r.register(name, help, typeGauge, labels, nil, nil)}
}

// Sample is one series a family read at scrape time reports: its value, and its label values in
// the order the family declared its labels. Each value is mapped into its declared set as a
// recorded value is, so a value outside it is written as other, and samples landing on one series
// are added together.
type Sample struct {
	Value       float64
	LabelValues []string
}

// GaugeFunc registers an unlabeled gauge whose value is read from read at every scrape, for a
// value something else already keeps, such as the runtime's goroutine count.
func (r *Registry) GaugeFunc(name, help string, read func() float64) {
	r.register(name, help, typeGauge, nil, nil, readOne(name, typeGauge, read))
}

// CounterFunc registers an unlabeled counter whose value is read from read at every scrape, for a
// count something else already keeps, such as the connection pool's waits. read must only go up
// over the life of the process, as a counter does.
func (r *Registry) CounterFunc(name, help string, read func() float64) {
	r.register(name, help, typeCounter, nil, nil, readOne(name, typeCounter, read))
}

// GaugeVecFunc registers a labeled gauge whose series are read from read at every scrape, for
// values something else keeps together, such as the connection pool's connections by state.
func (r *Registry) GaugeVecFunc(name, help string, read func() []Sample, labels ...Label) {
	r.register(name, help, typeGauge, labels, nil, readMany(name, typeGauge, read))
}

// CounterVecFunc registers a labeled counter whose series are read from read at every scrape, for
// counts something else keeps together, such as the connections the pool closed by reason.
func (r *Registry) CounterVecFunc(name, help string, read func() []Sample, labels ...Label) {
	r.register(name, help, typeCounter, labels, nil, readMany(name, typeCounter, read))
}

// readOne adapts an unlabeled family's read to the one sample it reports.
func readOne(name, typ string, read func() float64) func() []Sample {
	if read == nil {
		panic(fmt.Sprintf("metrics: %s is a %s read at scrape time with nothing to read", name, typ))
	}
	return func() []Sample { return []Sample{{Value: read()}} }
}

func readMany(name, typ string, read func() []Sample) func() []Sample {
	if read == nil {
		panic(fmt.Sprintf("metrics: %s is a %s read at scrape time with nothing to read", name, typ))
	}
	return read
}

// Histogram registers a histogram with fixed buckets, given as their upper bounds in ascending
// order; the +Inf bucket is always added and must not be given.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...Label) *Histogram {
	if len(buckets) == 0 {
		panic(fmt.Sprintf("metrics: %s is a histogram with no buckets", name))
	}
	for i, bound := range buckets {
		if math.IsNaN(bound) || math.IsInf(bound, 0) {
			panic(fmt.Sprintf("metrics: %s has the bucket %v; buckets are finite, and +Inf is always added", name, bound))
		}
		if i > 0 && bound <= buckets[i-1] {
			panic(fmt.Sprintf("metrics: %s has buckets that do not strictly increase at %v", name, bound))
		}
	}
	for _, label := range labels {
		if label.name == "le" {
			panic(fmt.Sprintf("metrics: %s declares the label le, which a histogram's buckets use", name))
		}
	}
	return &Histogram{r.register(name, help, typeHistogram, labels, slices.Clone(buckets), nil)}
}

// Families describes every registered family, in name order, each label carrying its declared set.
// A set read from a router is read here if nothing has read it yet.
func (r *Registry) Families() []Family {
	out := make([]Family, 0)
	for _, f := range r.sorted() {
		labels := make([]Label, len(f.labels))
		for i, set := range f.resolved() {
			values := set.values
			labels[i] = Label{name: set.name, description: set.description, values: func() []string { return values }}
		}
		out = append(out, Family{Name: f.name, Type: f.typ, Help: f.help, Labels: labels})
	}
	return out
}

func (r *Registry) register(name, help, typ string, labels []Label, buckets []float64, read func() []Sample) *family {
	if !metricNamePattern.MatchString(name) {
		panic(fmt.Sprintf("metrics: %q is not a metric name Prometheus can read", name))
	}
	if help == "" {
		panic(fmt.Sprintf("metrics: %s has no help", name))
	}
	if !utf8.ValidString(help) {
		panic(fmt.Sprintf("metrics: %s has invalid UTF-8 in its help", name))
	}
	deferred := false
	seen := map[string]bool{}
	for _, label := range labels {
		if !labelNamePattern.MatchString(label.name) || strings.HasPrefix(label.name, "__") {
			panic(fmt.Sprintf("metrics: %s declares %q, which is not a label name Prometheus allows", name, label.name))
		}
		if seen[label.name] {
			panic(fmt.Sprintf("metrics: %s declares the label %s twice", name, label.name))
		}
		seen[label.name] = true
		if label.described && strings.TrimSpace(label.description) == "" {
			panic(fmt.Sprintf("metrics: %s describes the label %s with no description", name, label.name))
		}
		deferred = deferred || label.deferred
	}

	f := &family{
		name:    name,
		help:    help,
		typ:     typ,
		labels:  slices.Clone(labels),
		buckets: buckets,
		read:    read,
		series:  map[string]*series{},
	}

	// A caller may recover from a failed deferred resolution. Replay the panic
	// on every use so a later scrape cannot mistake that failure for no labels.
	f.resolved = sync.OnceValue(f.resolve)

	// Histogram metadata uses the base name even though only its samples carry suffixes.
	names := []string{name}
	if typ == typeHistogram {
		names = append(names, name+"_bucket", name+"_sum", name+"_count")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range names {
		if owner, taken := r.owners[n]; taken {
			panic(fmt.Sprintf("metrics: %s conflicts with %s at %s", name, owner, n))
		}
	}
	// A set known now is checked now, so a bad one stops startup rather than the first request.
	if !deferred {
		f.resolved()
	}
	for _, n := range names {
		r.owners[n] = name
	}
	r.families = append(r.families, f)
	return f
}

// sorted returns the families in name order, which is the order the exposition writes them in.
func (r *Registry) sorted() []*family {
	r.mu.Lock()
	defer r.mu.Unlock()

	out := slices.Clone(r.families)
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// labelSet is a label's declared set as a family records against it.
type labelSet struct {
	name        string
	description string
	values      []string
	members     map[string]bool
}

type family struct {
	name, help, typ string
	labels          []Label
	buckets         []float64
	// read, when set, is where the family's series come from: read at every scrape rather than
	// recorded into series.
	read func() []Sample

	resolved func() []labelSet

	mu     sync.RWMutex
	series map[string]*series
}

// resolve reads every label's set once, checks it, and creates the one series an unlabeled family
// has, so it reads zero before anything is recorded in it.
func (f *family) resolve() []labelSet {
	sets := make([]labelSet, len(f.labels))
	for i, label := range f.labels {
		values := label.values()
		if len(values) == 0 {
			panic(fmt.Sprintf("metrics: %s declares the label %s with no values", f.name, label.name))
		}
		members := make(map[string]bool, len(values))
		for _, v := range values {
			if v == "" {
				panic(fmt.Sprintf("metrics: %s declares an empty value for %s", f.name, label.name))
			}
			if !utf8.ValidString(v) {
				panic(fmt.Sprintf("metrics: %s declares invalid UTF-8 for %s", f.name, label.name))
			}
			if members[v] {
				panic(fmt.Sprintf("metrics: %s declares the value %q for %s twice", f.name, v, label.name))
			}
			members[v] = true
		}
		sets[i] = labelSet{name: label.name, description: label.description, values: slices.Clone(values), members: members}
	}
	if len(sets) == 0 && f.read == nil {
		f.series[""] = f.newSeries(nil)
	}
	return sets
}

func (f *family) newSeries(values []string) *series {
	s := &series{values: values}
	if f.typ == typeHistogram {
		s.counts = make([]uint64, len(f.buckets)+1)
	}
	return s
}

// mapped maps label values into their declared sets: a value outside its set becomes other. It
// answers the mapped values and the key their series is held under. A count of values that is not
// the number of labels declared is a programming error, and panics.
func (f *family) mapped(values []string) ([]string, string) {
	sets := f.resolved()
	if len(values) != len(sets) {
		panic(fmt.Sprintf("metrics: %s has %d labels and was recorded with %d values", f.name, len(sets), len(values)))
	}
	mapped := make([]string, len(values))
	for i, v := range values {
		if sets[i].members[v] {
			mapped[i] = v
		} else {
			mapped[i] = other
		}
	}
	return mapped, strings.Join(mapped, "\xff")
}

// seriesFor returns the series for the given label values, each mapped into its declared set
// first.
func (f *family) seriesFor(values []string) *series {
	mapped, key := f.mapped(values)

	f.mu.RLock()
	s := f.series[key]
	f.mu.RUnlock()
	if s != nil {
		return s
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if s = f.series[key]; s == nil {
		s = f.newSeries(mapped)
		f.series[key] = s
	}
	return s
}

// snapshot returns the family's series ordered by their label values, label by label. A family
// read at scrape time is read now, into series of its own that nothing else holds.
func (f *family) snapshot() []*series {
	f.resolved()
	if f.read != nil {
		return f.readSeries()
	}
	f.mu.RLock()
	out := make([]*series, 0, len(f.series))
	for _, s := range f.series {
		out = append(out, s)
	}
	f.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool { return slices.Compare(out[i].values, out[j].values) < 0 })
	return out
}

// readSeries reads a family read at scrape time, mapping each sample's label values as a record's
// are and adding the samples that land on one series.
func (f *family) readSeries() []*series {
	byKey := map[string]*series{}
	for _, sample := range f.read() {
		mapped, key := f.mapped(sample.LabelValues)
		s := byKey[key]
		if s == nil {
			s = f.newSeries(mapped)
			byKey[key] = s
		}
		s.add(sample.Value)
	}

	out := make([]*series, 0, len(byKey))
	for _, s := range byKey {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return slices.Compare(out[i].values, out[j].values) < 0 })
	return out
}

// series is one combination of label values. A counter or gauge keeps its value as float64 bits,
// updated atomically; a histogram keeps its buckets, sum and count under a lock, so a scrape never
// reads a count that disagrees with its +Inf bucket.
type series struct {
	values []string
	bits   atomic.Uint64

	mu     sync.Mutex
	counts []uint64
	sum    float64
	count  uint64
}

func (s *series) add(delta float64) {
	for {
		old := s.bits.Load()
		if s.bits.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+delta)) {
			return
		}
	}
}

func (s *series) value() float64 { return math.Float64frombits(s.bits.Load()) }

// Counter is a registered counter.
type Counter struct{ f *family }

// Inc adds one to the series the label values name.
func (c *Counter) Inc(labelValues ...string) { c.Add(1, labelValues...) }

// Add adds delta, which must not be negative, to the series the label values name.
func (c *Counter) Add(delta float64, labelValues ...string) {
	if delta < 0 || math.IsNaN(delta) {
		panic(fmt.Sprintf("metrics: %s is a counter and was given %v; a counter only goes up", c.f.name, delta))
	}
	c.f.seriesFor(labelValues).add(delta)
}

// Gauge is a registered gauge.
type Gauge struct{ f *family }

// Set sets the series the label values name to v.
func (g *Gauge) Set(v float64, labelValues ...string) {
	g.f.seriesFor(labelValues).bits.Store(math.Float64bits(v))
}

// Add adds delta, which may be negative, to the series the label values name.
func (g *Gauge) Add(delta float64, labelValues ...string) {
	g.f.seriesFor(labelValues).add(delta)
}

// Histogram is a registered histogram.
type Histogram struct{ f *family }

// Observe records v in the series the label values name: in the first bucket whose upper bound is
// at or above it, or in +Inf.
func (h *Histogram) Observe(v float64, labelValues ...string) {
	s := h.f.seriesFor(labelValues)
	i := sort.SearchFloat64s(h.f.buckets, v)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.counts[i]++
	s.sum += v
	s.count++
}
