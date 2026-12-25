package iaa

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

// userTests holds the tests that use iaa the way a user does.
const userTests = "e2e/user_test.go"

// TestSpecIsCovered keeps docs/spec.md and the tests in step: every
// requirement needs a "spec: <ID>" comment on a test, and every such comment
// must name a requirement that exists.
func TestSpecIsCovered(t *testing.T) {
	doc, err := os.ReadFile("docs/spec.md")
	if err != nil {
		t.Fatal(err)
	}
	covered := map[string]int{}
	for _, m := range regexp.MustCompile(`(?m)^- \*\*([A-Z]+-\d+)\*\*: `).FindAllStringSubmatch(string(doc), -1) {
		if _, dup := covered[m[1]]; dup {
			t.Errorf("%s is defined twice", m[1])
		}
		covered[m[1]] = 0
	}
	if len(covered) == 0 {
		t.Fatal("no requirements found")
	}
	// The comment must sit directly on a test function.
	tag := regexp.MustCompile(`(?m)^// spec: (.+)\nfunc Test`)
	loose := regexp.MustCompile(`(?m)^\s*// spec: `)
	err = fs.WalkDir(os.DirFS("."), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(p, "_test.go") || p == "spec_test.go" {
			return err
		}
		b, err := os.ReadFile(p)
		tags := tag.FindAllStringSubmatch(string(b), -1)
		if n := len(loose.FindAll(b, -1)); n != len(tags) {
			t.Errorf("%s: %d spec comments, but only %d are directly above a test", p, n, len(tags))
		}
		for _, m := range tags {
			for _, id := range strings.Split(m[1], ", ") {
				if strings.HasPrefix(id, "UI-") && p != userTests {
					t.Errorf("%s: %s is about what the user sees, so its test belongs in %s", p, id, userTests)
				}
				if _, ok := covered[id]; !ok {
					t.Errorf("%s refers to unknown requirement %q", p, id)
				}
				covered[id]++
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for id, n := range covered {
		if n == 0 {
			t.Errorf("%s has no test", id)
		}
	}
}

// TestUserTestsTakeTheUsersPath makes sure that the user's view is tested
// through the real command, and that no subcommand is left out.
func TestUserTestsTakeTheUsersPath(t *testing.T) {
	b, err := os.ReadFile(userTests)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"iaa/internal/session"`) {
		t.Errorf("%s must start the iaa command instead of using internal/session", userTests)
	}
	src, err := os.ReadFile("cmd/iaa/main.go")
	if err != nil {
		t.Fatal(err)
	}
	commands := regexp.MustCompile(`(?m)^  iaa (\w+)`).FindAllStringSubmatch(string(src), -1)
	if len(commands) == 0 {
		t.Fatal("no subcommands found in the usage")
	}
	for _, c := range commands {
		if !strings.Contains(string(b), `iaa(t, "`+c[1]+`"`) {
			t.Errorf("%s never runs \"iaa %s\"", userTests, c[1])
		}
	}
}
