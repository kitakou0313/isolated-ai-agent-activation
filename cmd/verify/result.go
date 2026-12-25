package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"iaa/internal/spec"
)

// status is the outcome of a test.
type status int

const (
	notRun status = iota // also skipped, because then nothing was judged
	passed
	failed
)

func (s status) String() string { return [...]string{"未実行", "成功", "失敗"}[s] }

// verdict is the outcome of a requirement.
type verdict int

const (
	unverified verdict = iota
	met
	violated
)

func (v verdict) String() string { return [...]string{"未検証", "達成", "未達"}[v] }

// maxOutput bounds what is kept of one test's output.
const maxOutput = 64 << 10

type run struct {
	name     string // relative to the test function; empty for the function itself
	status   status
	started  bool
	finished bool
	elapsed  time.Duration
}

// outcome is everything known about one test function.
type outcome struct {
	runs   []*run // the function itself, then its subtests in order
	output tail
}

func (o *outcome) find(name string) *run {
	for _, r := range o.runs {
		if r.name == name {
			return r
		}
	}
	r := &run{name: name}
	if name == "" { // the function itself comes first even if a subtest is seen first
		o.runs = append([]*run{r}, o.runs...)
	} else {
		o.runs = append(o.runs, r)
	}
	return r
}

// result judges a single run. Whatever began but never ended was cut off by a
// panic or a timeout.
func (r *run) result() status {
	if r.started && !r.finished {
		return failed
	}
	return r.status
}

// status judges the function together with its subtests: a skipped subtest
// means that a part was not checked.
func (o *outcome) status() status {
	if o == nil || len(o.runs) == 0 {
		return notRun
	}
	all := passed
	for _, r := range o.runs {
		switch r.result() {
		case failed:
			return failed
		case notRun:
			all = notRun
		}
	}
	return all
}

// tail keeps the end of a text, where the reason for a failure usually is.
type tail struct {
	text []byte
	cut  bool
}

func (t *tail) add(s string) {
	t.text = append(t.text, s...)
	if len(t.text) > 2*maxOutput { // not every time, because it copies
		t.trim()
	}
}

func (t *tail) trim() {
	if n := len(t.text) - maxOutput; n > 0 {
		t.text, t.cut = append([]byte(nil), t.text[n:]...), true
	}
}

func (t *tail) String() string {
	t.trim()
	s := strings.ToValidUTF8(string(t.text), "")
	if t.cut {
		return "（先頭部分を省略）\n" + s
	}
	return s
}

type testKey struct{ dir, name string }

// results collects the events of one or more "go test -json" runs.
type results struct {
	tests    map[testKey]*outcome
	packages map[string]*tail // output that belongs to no test, by directory
	broken   []string         // directories of failed packages, in order
}

func newResults() *results {
	return &results{tests: map[testKey]*outcome{}, packages: map[string]*tail{}}
}

const module = "iaa"

// dirOf turns an import path such as "iaa/e2e" into the directory "e2e".
// Builds of tests are named "iaa/e2e [iaa/e2e.test]".
func dirOf(importPath string) string {
	p, _, _ := strings.Cut(importPath, " ")
	p = strings.TrimSuffix(p, ".test")
	if p == module {
		return "."
	}
	return strings.TrimPrefix(p, module+"/")
}

func (r *results) packageOutput(dir string) *tail {
	if r.packages[dir] == nil {
		r.packages[dir] = &tail{}
	}
	return r.packages[dir]
}

// read consumes the output of "go test -json". It calls progress for every
// test function and package that ends; a package has no test name.
func (r *results) read(in io.Reader, progress func(dir, test string, s status)) error {
	lines := bufio.NewReader(in)
	for {
		line, err := lines.ReadBytes('\n')
		if len(line) > 0 {
			r.event(line, progress)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (r *results) event(line []byte, progress func(dir, test string, s status)) {
	var e struct {
		Action, Package, ImportPath, Test, Output string
		Elapsed                                   float64
	}
	if json.Unmarshal(line, &e) != nil || e.Action == "" {
		r.packageOutput("").add(string(line)) // for example, a complaint of the go command
		return
	}
	if e.Action == "build-output" {
		r.packageOutput(dirOf(e.ImportPath)).add(e.Output)
		return
	}
	end, ends := map[string]status{"pass": passed, "fail": failed, "skip": notRun}[e.Action]
	dir := dirOf(e.Package)
	if e.Test == "" {
		if e.Action == "output" {
			r.packageOutput(dir).add(e.Output)
		}
		if ends && e.Package != "" {
			if end == failed {
				r.broken = append(r.broken, dir)
			}
			if end != notRun { // no test files
				progress(dir, "", end)
			}
		}
		return
	}
	name, sub, _ := strings.Cut(e.Test, "/")
	key := testKey{dir, name}
	if r.tests[key] == nil {
		r.tests[key] = &outcome{}
	}
	o := r.tests[key]
	x := o.find(sub)
	switch {
	case e.Action == "run":
		x.started = true
	case e.Action == "output":
		o.output.add(e.Output)
	case ends:
		x.finished, x.status, x.elapsed = true, end, time.Duration(e.Elapsed*float64(time.Second))
		if sub == "" {
			progress(dir, name, o.status())
		}
	}
}

// judge decides about a requirement. Only a full set of successful tests
// counts; there is no "mostly met".
func judge(statuses []status) verdict {
	v := met
	if len(statuses) == 0 {
		v = unverified
	}
	for _, s := range statuses {
		switch s {
		case failed:
			return violated
		case notRun:
			v = unverified
		}
	}
	return v
}

// evidence is one test with its outcome.
type evidence struct {
	spec.Test
	outcome *outcome
}

func (e evidence) Status() status { return e.outcome.status() }

type judged struct {
	spec.Requirement
	Verdict verdict
	Tests   []evidence
	Passed  int
}

// summary is the result of the whole verification.
type summary struct {
	Requirements []judged
	Others       []evidence // tests that belong to no requirement
	Broken       []brokenPackage
	Counts       map[verdict]int
	FailedTests  []evidence
}

// brokenPackage failed although none of its tests did, for example because it
// does not compile.
type brokenPackage struct{ Dir, Output string }

func summarize(s *spec.Spec, r *results) *summary {
	sum := &summary{Counts: map[verdict]int{}}
	byID := map[string][]evidence{}
	for _, t := range s.Tests {
		e := evidence{t, r.tests[testKey{t.Dir, t.Name}]}
		if e.Status() == failed {
			sum.FailedTests = append(sum.FailedTests, e)
		}
		if len(t.IDs) == 0 {
			sum.Others = append(sum.Others, e)
		}
		for _, id := range t.IDs {
			byID[id] = append(byID[id], e)
		}
	}
	for _, q := range s.Requirements {
		j := judged{Requirement: q, Tests: byID[q.ID]}
		var statuses []status
		for _, e := range j.Tests {
			statuses = append(statuses, e.Status())
			if e.Status() == passed {
				j.Passed++
			}
		}
		j.Verdict = judge(statuses)
		sum.Counts[j.Verdict]++
		sum.Requirements = append(sum.Requirements, j)
	}
	for _, dir := range r.broken {
		// Usually a failed test is the reason, and is reported by itself.
		if slices.ContainsFunc(sum.FailedTests, func(e evidence) bool { return e.Dir == dir }) {
			continue
		}
		sum.Broken = append(sum.Broken, brokenPackage{dir, r.packageOutput(dir).String()})
	}
	return sum
}

// failed reports whether anything went wrong, with or without a requirement.
func (s *summary) failed() bool {
	return len(s.FailedTests) > 0 || len(s.Broken) > 0 || s.Counts[violated] > 0
}
