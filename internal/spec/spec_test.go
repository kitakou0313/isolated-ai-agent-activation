package spec

import (
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

const doc = `# 仕様

- not a requirement

## A

- **A-1**: first
- **A-2**: second

## 保証の対象外

- everything else
`

func load(t *testing.T, doc, test string) (*Spec, string) {
	t.Helper()
	s, problems, err := Load(fstest.MapFS{Doc: {Data: []byte(doc)}, "x/y_test.go": {Data: []byte("package y\n\n" + test)}})
	if err != nil {
		t.Fatal(err)
	}
	return s, strings.Join(problems, "\n")
}

const good = "// Why.\n// checks: both.\n// spec: A-1, A-2\nfunc TestBoth(t *testing.T) {}\n"

func TestLoad(t *testing.T) {
	s, problems := load(t, doc, good+"\nfunc TestMain(m *testing.M) {}\nfunc Testing() {}\nfunc TestOther(t *testing.T) { _ = `\n// spec: in a string\n` }\n")
	want := &Spec{
		Requirements: []Requirement{{"A-1", "A", "first"}, {"A-2", "A", "second"}},
		OutOfScope:   []string{"everything else"},
		Tests: []Test{
			{Dir: "x", Name: "TestBoth", File: "x/y_test.go", Line: 6, Checks: "both.", IDs: []string{"A-1", "A-2"}},
			{Dir: "x", Name: "TestOther", File: "x/y_test.go", Line: 10},
		},
	}
	if problems != "" || !reflect.DeepEqual(s, want) {
		t.Errorf("problems %q\ngot  %+v\nwant %+v", problems, s, want)
	}
}

func TestMistakesAreReported(t *testing.T) {
	for name, c := range map[string]struct{ doc, test, want string }{
		"defined twice":     {doc + "- **A-1**: again\n", good, "A-1 is defined twice"},
		"no requirements":   {"# empty\n", "", "no requirements found"},
		"no test":           {doc, strings.Replace(good, "A-1, ", "", 1), "A-1 has no test"},
		"unknown":           {doc, strings.Replace(good, "A-2", "A-2, B-1", 1), `unknown requirement "B-1"`},
		"no description":    {doc, strings.Replace(good, "// checks: both.\n", "", 1), `TestBoth has no "checks" comment`},
		"empty description": {doc, strings.Replace(good, "both.", "", 1), `TestBoth has no "checks" comment`},
		"wrong order":       {doc, "// spec: A-1, A-2\n// checks: both.\nfunc TestBoth(t *testing.T) {}\n", "is not directly above a test"},
		"detached":          {doc, strings.Replace(good, "func", "\nfunc", 1), "is not directly above a test"},
		"not on a test":     {doc, good + "\n// spec: A-1\nfunc helper() {}\n", "is not directly above a test"},
		"inside a function": {doc, good + "\nfunc helper() {\n\t// spec: A-1\n}\n", "is not directly above a test"},
	} {
		if _, problems := load(t, c.doc, c.test); !strings.Contains(problems, c.want) {
			t.Errorf("%s: got %q, want %q", name, problems, c.want)
		}
	}
}
