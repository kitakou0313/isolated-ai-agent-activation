// Command verify runs the tests and reports, for every requirement in
// docs/spec.md, whether it is met and which tests show it.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"iaa/internal/spec"
)

const reportPath = "reports/verification.html"

var (
	unitTests = []string{"go", "test", "-json", "-count=1", "./..."}
	e2eTests  = []string{"go", "test", "-json", "-tags", "e2e", "-count=1", "-parallel", "4", "./e2e"}
)

func main() {
	unit := flag.Bool("unit", false, "skip the e2e tests, which need Docker")
	flag.Parse()
	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	ok, err := verify(*unit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify:", err)
		os.Exit(1)
	}
	if !ok {
		os.Exit(1)
	}
}

func verify(unit bool) (ok bool, err error) {
	s, problems, err := spec.Load(os.DirFS("."))
	if err != nil {
		return false, fmt.Errorf("run this in the root of the repository: %w", err)
	}
	if len(problems) > 0 {
		return false, fmt.Errorf("the requirements and the tests do not fit together:\n  %s", strings.Join(problems, "\n  "))
	}
	c := conditions{Start: time.Now(), Unit: unit, Go: runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH}
	c.Commit, c.Changed = commit()

	commands := [][]string{unitTests}
	if !unit {
		commands = append(commands, e2eTests)
	}
	r := newResults()
	for _, args := range commands {
		c.Commands = append(c.Commands, strings.Join(args, " "))
		fmt.Printf("実行: %s\n", strings.Join(args, " "))
		if err := runTests(r, args); err != nil {
			c.Errors = append(c.Errors, err.Error())
			fmt.Println("  " + err.Error())
		}
	}
	c.Elapsed = time.Since(c.Start)

	sum := summarize(s, r)
	var page bytes.Buffer
	if err := writeReport(&page, s, sum, c); err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(reportPath), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(reportPath, page.Bytes(), 0o644); err != nil {
		return false, err
	}
	printSummary(os.Stdout, sum, c)
	return succeeded(sum, c), nil
}

// succeeded decides the exit code. Leaving out the e2e tests on purpose is not
// a failure, although the report then calls requirements unverified.
func succeeded(sum *summary, c conditions) bool {
	return !sum.failed() && len(c.Errors) == 0 && (c.Unit || sum.Counts[unverified] == 0)
}

// runTests returns an error if the go command failed for a reason that the
// events do not show.
func runTests(r *results, args []string) error {
	cmd := exec.Command(args[0], args[1:]...)
	var complaints tail
	cmd.Stderr = io.MultiWriter(os.Stderr, writerFunc(complaints.add))
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	before := len(r.broken)
	readErr := r.read(out, func(dir, test string, s status) {
		switch {
		case test == "":
			fmt.Printf("  %s %s\n", s, dir)
		case s == failed || dir == "e2e": // slow enough to want a sign of life
			fmt.Printf("  %s %s %s\n", s, dir, test)
		}
	})
	err = cmd.Wait()
	if readErr != nil {
		return readErr
	}
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || len(r.broken) == before) {
		return fmt.Errorf("%s: %w\n%s", strings.Join(args, " "), err, complaints.String()+r.packageOutput("").String())
	}
	return nil
}

type writerFunc func(string)

func (f writerFunc) Write(p []byte) (int, error) { f(string(p)); return len(p), nil }

// commit names the version under test, and whether it has local changes.
func commit() (id string, changed bool) {
	out, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return "", false
	}
	status, err := exec.Command("git", "status", "--porcelain").Output()
	return strings.TrimSpace(string(out)), err != nil || len(status) > 0
}

func printSummary(w io.Writer, sum *summary, c conditions) {
	fmt.Fprintf(w, "\n%s\n", headline(sum, c))
	fmt.Fprintf(w, "要件 %d件: 達成 %d、未達 %d、未検証 %d\n", len(sum.Requirements), sum.Counts[met], sum.Counts[violated], sum.Counts[unverified])
	for _, v := range []verdict{violated, unverified} {
		if sum.Counts[v] == 0 {
			continue
		}
		var ids []string
		for _, q := range sum.Requirements {
			if q.Verdict == v {
				ids = append(ids, q.ID)
			}
		}
		fmt.Fprintf(w, "%s: %s\n", v, strings.Join(ids, ", "))
	}
	for _, t := range sum.FailedTests {
		fmt.Fprintf(w, "失敗したテスト: %s (%s:%d)\n", t.Name, t.File, t.Line)
	}
	for _, p := range sum.Broken {
		fmt.Fprintf(w, "失敗したパッケージ: %s\n", p.Dir)
	}
	fmt.Fprintf(w, "レポート: %s\n", reportPath)
}
