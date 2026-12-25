package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"iaa/internal/spec"
)

// events is what "go test -json" of Go 1.26 prints, without the times.
const events = `{"ImportPath":"iaa/b [iaa/b.test]","Action":"build-output","Output":"b_test.go:3:26: undefined: x\n"}
{"ImportPath":"iaa/b [iaa/b.test]","Action":"build-fail"}
{"Action":"output","Package":"iaa/b","Output":"FAIL\tiaa/b [build failed]\n"}
{"Action":"fail","Package":"iaa/b","Elapsed":0,"FailedBuild":"iaa/b [iaa/b.test]"}
{"Action":"run","Package":"iaa","Test":"TestSame"}
{"Action":"pass","Package":"iaa","Test":"TestSame","Elapsed":0.5}
{"Action":"pass","Package":"iaa","Elapsed":1}
{"Action":"run","Package":"iaa/p","Test":"TestSame"}
{"Action":"output","Package":"iaa/p","Test":"TestSame","Output":"<b>broken</b>\n"}
{"Action":"fail","Package":"iaa/p","Test":"TestSame","Elapsed":0}
{"Action":"run","Package":"iaa/p","Test":"TestSkip"}
{"Action":"skip","Package":"iaa/p","Test":"TestSkip","Elapsed":0}
{"Action":"run","Package":"iaa/p","Test":"TestSkipSub"}
{"Action":"run","Package":"iaa/p","Test":"TestSkipSub/codex"}
{"Action":"skip","Package":"iaa/p","Test":"TestSkipSub/codex","Elapsed":0}
{"Action":"run","Package":"iaa/p","Test":"TestSkipSub/claude"}
{"Action":"pass","Package":"iaa/p","Test":"TestSkipSub/claude","Elapsed":0}
{"Action":"pass","Package":"iaa/p","Test":"TestSkipSub","Elapsed":0}
{"Action":"run","Package":"iaa/p","Test":"TestCutOff"}
{"Action":"pause","Package":"iaa/p","Test":"TestCutOff"}
{"Action":"fail","Package":"iaa/p","Elapsed":2.5}
a complaint that is not JSON
`

func test(dir, name string, ids ...string) spec.Test {
	return spec.Test{Dir: dir, Name: name, File: dir + "/x_test.go", Line: 1, Checks: "checks " + name, IDs: ids}
}

var fixture = &spec.Spec{
	Requirements: []spec.Requirement{
		{ID: "A-1", Section: "A", Text: "`met` & more"}, {ID: "A-2", Section: "A", Text: "one failed"}, {ID: "A-3", Section: "A", Text: "skipped"},
		{ID: "B-1", Section: "B", Text: "partly skipped"}, {ID: "B-2", Section: "B", Text: "cut off"}, {ID: "B-3", Section: "B", Text: "not built"},
		{ID: "B-4", Section: "B", Text: "met and never run"},
	},
	OutOfScope: []string{"the rest"},
	Tests: []spec.Test{
		test(".", "TestSame", "A-1", "A-2", "B-4"), test("p", "TestSame", "A-2"), test("p", "TestSkip", "A-3"),
		test("p", "TestSkipSub", "B-1"), test("p", "TestCutOff", "B-2"), test("b", "TestX", "B-3"), test("e2e", "TestE2E", "B-4"), test("e2e", "TestOther"),
	},
}

func summaryOf(t *testing.T, s *spec.Spec, events string) *summary {
	t.Helper()
	r := newResults()
	if err := r.read(strings.NewReader(events), func(string, string, status) {}); err != nil {
		t.Fatal(err)
	}
	return summarize(s, r)
}

func TestVerdicts(t *testing.T) {
	sum := summaryOf(t, fixture, events)
	want := map[string]verdict{"A-1": met, "A-2": violated, "A-3": unverified, "B-1": unverified, "B-2": violated, "B-3": unverified, "B-4": unverified}
	for _, q := range sum.Requirements {
		if q.Verdict != want[q.ID] {
			t.Errorf("%s: %s, want %s", q.ID, q.Verdict, want[q.ID])
		}
	}
	if sum.Counts[met] != 1 || sum.Counts[violated] != 2 || sum.Counts[unverified] != 4 {
		t.Errorf("%v", sum.Counts)
	}
	var failures []string
	for _, e := range sum.FailedTests {
		failures = append(failures, e.Dir+" "+e.Name)
	}
	if !slices.Equal(failures, []string{"p TestSame", "p TestCutOff"}) {
		t.Errorf("failed tests: %q", failures)
	}
	// p failed because of its tests, so only b needs an explanation of its own.
	if len(sum.Broken) != 1 || sum.Broken[0].Dir != "b" || !strings.Contains(sum.Broken[0].Output, "undefined: x") {
		t.Errorf("broken packages: %+v", sum.Broken)
	}
	if judge(nil) != unverified {
		t.Error("a requirement without tests counts as met")
	}
}

func TestExitCode(t *testing.T) {
	s := &spec.Spec{Requirements: fixture.Requirements[:1], Tests: []spec.Test{test(".", "TestSame", "A-1"), test("p", "TestOther")}}
	pass := `{"Action":"pass","Package":"iaa","Test":"TestSame"}` + "\n"
	for name, c := range map[string]struct {
		events   string
		c        conditions
		ok       bool
		headline string
	}{
		"all met":               {pass, conditions{}, true, "全要件を達成"},
		"unverified":            {"", conditions{}, false, "未検証の要件あり"},
		"unverified on purpose": {"", conditions{Unit: true}, true, "未検証の要件あり"},
		"violated":              {strings.Replace(pass, "pass", "fail", 1), conditions{Unit: true}, false, "未達の要件あり"},
		"other test failed":     {pass + `{"Action":"fail","Package":"iaa/p","Test":"TestOther"}`, conditions{Unit: true}, false, "テストの失敗あり"},
		"package failed":        {pass + `{"Action":"fail","Package":"iaa/p"}`, conditions{Unit: true}, false, "テストの失敗あり"},
		"the go command failed": {pass, conditions{Errors: []string{"x"}}, false, "テストの失敗あり"},
	} {
		sum := summaryOf(t, s, c.events)
		if ok, h := succeeded(sum, c.c), headline(sum, c.c); ok != c.ok || h != c.headline {
			t.Errorf("%s: %v %q", name, ok, h)
		}
	}
}

func TestReport(t *testing.T) {
	var b bytes.Buffer
	sum := summaryOf(t, fixture, events)
	if err := writeReport(&b, fixture, sum, conditions{Start: time.Now(), Commit: "abc", Changed: true, Commands: []string{"go test"}}); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{
		`<details class="req" id="A-1">`, `<details class="req" id="A-2" open>`, `<details class="req" id="A-3" open>`,
		"<code>met</code> &amp; more", "checks TestSkipSub", "p/x_test.go:1", "&lt;b&gt;broken&lt;/b&gt;", "undefined: x",
		"2件のうち 1件が成功", "未コミットの変更あり", "未達の要件あり", "the rest", "codex <b class=\"open\">未実行</b>", "TestOther",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if strings.Contains(page, "<b>broken") {
		t.Error("test output is not escaped")
	}
}

func TestLongOutputKeepsItsEnd(t *testing.T) {
	var x tail
	for range maxOutput {
		x.add("あ")
	}
	x.add("the reason")
	if s := x.String(); len(s) > maxOutput+100 || !strings.HasSuffix(s, "あthe reason") || !strings.HasPrefix(s, "（先頭部分を省略）") {
		t.Errorf("%d bytes", len(s))
	}
}
