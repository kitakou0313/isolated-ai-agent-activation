package main

import (
	_ "embed"
	"html/template"
	"io"
	"strings"
	"time"

	"iaa/internal/spec"
)

//go:embed report.html
var reportHTML string

// conditions say how the results came about.
type conditions struct {
	Start    time.Time
	Elapsed  time.Duration
	Unit     bool
	Commit   string
	Changed  bool
	Go       string
	Commands []string
	Errors   []string // the go command itself failed
}

func headline(sum *summary, c conditions) string {
	switch {
	case sum.Counts[violated] > 0:
		return "未達の要件あり"
	case sum.failed() || len(c.Errors) > 0:
		return "テストの失敗あり"
	case sum.Counts[unverified] > 0:
		return "未検証の要件あり"
	}
	return "全要件を達成"
}

type section struct {
	Name         string
	Requirements []judged
}

// Subtests are the runs below the test function.
func (e evidence) Subtests() (subs []run) {
	if e.outcome == nil {
		return nil
	}
	for _, r := range e.outcome.runs {
		if r.name != "" {
			subs = append(subs, *r)
		}
	}
	return subs
}

// Elapsed is empty for a test that did not run, and for one with subtests: Go
// does not count parallel subtests, which have times of their own.
func (e evidence) Elapsed() string {
	if e.outcome == nil || len(e.outcome.runs) != 1 {
		return ""
	}
	return e.outcome.runs[0].Elapsed()
}

// Output is shown only where something needs an explanation.
func (e evidence) Output() string {
	if e.outcome == nil || e.Status() == passed {
		return ""
	}
	return e.outcome.output.String()
}

func (r run) Name() string   { return r.name }
func (r run) Status() status { return r.result() }

func (r run) Elapsed() string {
	if !r.finished {
		return ""
	}
	return r.elapsed.Round(10 * time.Millisecond).String()
}

// class is the CSS class for a verdict or a status.
func class(v any) string {
	switch v {
	case met, passed:
		return "good"
	case violated, failed:
		return "bad"
	}
	return "open"
}

// inline turns `code` into markup and escapes everything else.
func inline(s string) template.HTML {
	var b strings.Builder
	parts := strings.Split(s, "`")
	for i, p := range parts {
		code := i%2 == 1 && i < len(parts)-1
		switch {
		case code:
			b.WriteString("<code>" + template.HTMLEscapeString(p) + "</code>")
		case i%2 == 1: // no closing mark
			b.WriteString("`" + template.HTMLEscapeString(p))
		default:
			b.WriteString(template.HTMLEscapeString(p))
		}
	}
	return template.HTML(b.String())
}

var page = template.Must(template.New("report").Funcs(template.FuncMap{"class": class, "inline": inline}).Parse(reportHTML))

func writeReport(w io.Writer, s *spec.Spec, sum *summary, c conditions) error {
	var sections []section
	for _, q := range sum.Requirements {
		if n := len(sections); n == 0 || sections[n-1].Name != q.Section {
			sections = append(sections, section{Name: q.Section})
		}
		last := &sections[len(sections)-1]
		last.Requirements = append(last.Requirements, q)
	}
	verdictClass := "good"
	if sum.failed() || len(c.Errors) > 0 {
		verdictClass = "bad"
	} else if sum.Counts[unverified] > 0 {
		verdictClass = "open"
	}
	return page.Execute(w, map[string]any{
		"Headline": headline(sum, c), "Class": verdictClass,
		"Total": len(sum.Requirements), "Met": sum.Counts[met], "Violated": sum.Counts[violated], "Unverified": sum.Counts[unverified],
		"Conditions": c, "Start": c.Start.Format("2006-01-02 15:04:05 MST"), "Elapsed": c.Elapsed.Round(time.Second).String(),
		"Sections": sections, "Others": sum.Others, "Broken": sum.Broken, "OutOfScope": s.OutOfScope,
	})
}
