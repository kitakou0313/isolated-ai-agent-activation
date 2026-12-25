package iaa

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"iaa/internal/spec"
)

// userTests holds the tests that use iaa the way a user does.
const userTests = "e2e/user_test.go"

// TestSpecIsCovered keeps docs/spec.md and the tests in step: every
// requirement needs a test with a "spec: <ID>" comment, every such comment must
// name a requirement that exists, and a "checks: " comment has to say what the
// test judges.
func TestSpecIsCovered(t *testing.T) {
	s, problems, err := spec.Load(os.DirFS("."))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
	for _, x := range s.Tests {
		for _, id := range x.IDs {
			if strings.HasPrefix(id, "UI-") && x.File != userTests {
				t.Errorf("%s: %s is about what the user sees, so its test belongs in %s", x.File, id, userTests)
			}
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
