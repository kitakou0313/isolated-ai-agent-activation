// Package spec reads the requirements in docs/spec.md and finds the tests
// that belong to them. A test names its requirements in a comment, and says in
// plain words what it checks:
//
//	// checks: <what the test really judges>
//	// spec: <ID>, <ID>
//	func TestX(t *testing.T) {
package spec

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Doc is where the requirements are defined.
const Doc = "docs/spec.md"

// outOfScope is the section that lists what is not guaranteed.
const outOfScope = "保証の対象外"

type Requirement struct{ ID, Section, Text string }

// Test is one test function. Without IDs, it belongs to no requirement.
type Test struct {
	Dir    string // the package's directory, "." for the root
	Name   string
	File   string
	Line   int
	Checks string
	IDs    []string
}

type Spec struct {
	Requirements []Requirement // in the order of the document
	OutOfScope   []string
	Tests        []Test
}

var (
	requirement = regexp.MustCompile(`^- \*\*([A-Z]+-\d+)\*\*: (.+)$`)
	testName    = regexp.MustCompile(`^Test($|[^a-z])`)
)

// Load reads the repository at fsys. The problems are mistakes in the document
// or in the comments; err means that something could not be read at all.
func Load(fsys fs.FS) (s *Spec, problems []string, err error) {
	doc, err := fs.ReadFile(fsys, Doc)
	if err != nil {
		return nil, nil, err
	}
	s = &Spec{}
	report := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	known := map[string]bool{}
	section := ""
	for _, line := range strings.Split(string(doc), "\n") {
		if h, ok := strings.CutPrefix(line, "## "); ok {
			section = strings.TrimSpace(h)
		} else if m := requirement.FindStringSubmatch(line); m != nil {
			if known[m[1]] {
				report("%s is defined twice", m[1])
				continue
			}
			known[m[1]] = true
			s.Requirements = append(s.Requirements, Requirement{ID: m[1], Section: section, Text: m[2]})
		} else if item, ok := strings.CutPrefix(line, "- "); ok && section == outOfScope {
			s.OutOfScope = append(s.OutOfScope, item)
		}
	}
	if len(s.Requirements) == 0 {
		report("no requirements found")
	}

	err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, "_test.go") {
			return err
		}
		tests, bad, err := readTests(fsys, p)
		s.Tests = append(s.Tests, tests...)
		problems = append(problems, bad...)
		return err
	})
	if err != nil {
		return nil, nil, err
	}

	covered := map[string]bool{}
	for _, t := range s.Tests {
		for _, id := range t.IDs {
			if !known[id] {
				report("%s refers to unknown requirement %q", t.File, id)
			}
			covered[id] = true
		}
	}
	for _, r := range s.Requirements {
		if !covered[r.ID] {
			report("%s has no test", r.ID)
		}
	}
	return s, problems, nil
}

func readTests(fsys fs.FS, p string) (tests []Test, problems []string, err error) {
	b, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, nil, err
	}
	files := token.NewFileSet()
	f, err := parser.ParseFile(files, p, b, parser.ParseComments)
	if err != nil {
		return nil, nil, err
	}
	used := map[*ast.Comment]bool{}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name == "TestMain" || !testName.MatchString(fn.Name.Name) {
			continue
		}
		t := Test{Dir: path.Dir(p), Name: fn.Name.Name, File: p, Line: files.Position(fn.Pos()).Line}
		// The comments must be the last two lines above the function.
		if fn.Doc != nil {
			lines := fn.Doc.List
			last := lines[len(lines)-1]
			if ids, ok := strings.CutPrefix(last.Text, "// spec: "); ok {
				used[last] = true
				t.IDs = strings.Split(ids, ", ")
				if len(lines) > 1 {
					above := lines[len(lines)-2]
					if text, ok := strings.CutPrefix(above.Text, "// checks: "); ok {
						used[above] = true
						t.Checks = strings.TrimSpace(text)
					}
				}
				if t.Checks == "" {
					problems = append(problems, fmt.Sprintf("%s:%d: %s has no \"checks\" comment directly above its \"spec\" comment", p, t.Line, t.Name))
				}
			}
		}
		tests = append(tests, t)
	}
	for _, c := range slices.Concat(commentLists(f)...) {
		if (strings.HasPrefix(c.Text, "// spec:") || strings.HasPrefix(c.Text, "// checks:")) && !used[c] {
			problems = append(problems, fmt.Sprintf("%s:%d: %q is not directly above a test", p, files.Position(c.Pos()).Line, c.Text))
		}
	}
	return tests, problems, nil
}

func commentLists(f *ast.File) (lists [][]*ast.Comment) {
	for _, g := range f.Comments {
		lists = append(lists, g.List)
	}
	return lists
}
