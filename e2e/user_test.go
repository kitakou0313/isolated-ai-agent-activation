//go:build e2e

package e2e

// The tests in this file take the user's place: they start the real iaa in a
// terminal, type, and judge only what is visible at that moment. Text that was
// printed but has since been covered does not count. "go test ." keeps
// internal/session out of this file, because going around the command line is
// how a covered address once went unnoticed.

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"charm.land/cvt"
	uv "github.com/charmbracelet/ultraviolet"
	"github.com/creack/pty"
)

const (
	columns, rows = 120, 24
	waiting       = "Press Enter to start the agent"
)

// terminal is a window in which one iaa command runs.
type terminal struct {
	t      *testing.T
	screen *cvt.SafeEmulator
	pty    *os.File
	cmd    *exec.Cmd
	opened string // file with the address the command opened in a browser
	done   chan struct{}
}

// iaa types a command into a new terminal.
func iaa(t *testing.T, args ...string) *terminal {
	t.Helper()
	bin := t.TempDir()
	u := &terminal{t: t, screen: cvt.NewSafeEmulator(columns, rows), opened: filepath.Join(bin, "opened"), done: make(chan struct{})}
	// Replaces the command that would start the Mac's own browser.
	if err := os.WriteFile(filepath.Join(bin, "open"), []byte("#!/bin/sh\nprintf %s \"$1\" >\"$IAA_E2E_OPENED\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	u.cmd = exec.Command(iaaBinary, args...)
	u.cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "IAA_E2E_OPENED="+u.opened, "TERM=xterm-256color")
	var err error
	if u.pty, err = pty.StartWithSize(u.cmd, &pty.Winsize{Cols: columns, Rows: rows}); err != nil {
		t.Fatal(err)
	}
	go io.Copy(u.pty, u.screen) // answers to questions such as where the cursor is
	go func() {
		io.Copy(u.screen, u.pty)
		u.cmd.Wait()
		close(u.done)
	}()
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the screen of \"iaa %s\" at the end:\n%s", args[0], u.visible())
		}
		u.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-u.done:
		case <-time.After(90 * time.Second):
			t.Errorf("iaa %s does not end", args[0])
			u.cmd.Process.Kill()
		}
		u.pty.Close()
		u.screen.Close()
	})
	return u
}

// visible is the text on the screen right now, as if copied with the mouse.
func (u *terminal) visible() string {
	return strings.TrimRight(u.screen.Text(uv.Pos(0, 0), uv.Pos(columns-1, rows-1)), "\n")
}

func (u *terminal) press(keys string) { io.WriteString(u.pty, keys) }

// waitFor returns the first screen that shows one of the texts.
func (u *terminal) waitFor(texts ...string) string {
	u.t.Helper()
	for end := time.Now().Add(90 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		s := u.visible()
		for _, x := range texts {
			if strings.Contains(s, x) {
				return s
			}
		}
		select {
		case <-u.done:
			u.t.Fatalf("iaa ended without showing any of %q", texts)
		default:
		}
	}
	u.t.Fatalf("none of %q appeared", texts)
	return ""
}

// exit waits for the command to end and returns its exit code.
func (u *terminal) exit() int {
	u.t.Helper()
	select {
	case <-u.done:
	case <-time.After(90 * time.Second):
		u.t.Fatal("iaa does not end")
	}
	return u.cmd.ProcessState.ExitCode()
}

// notice is what iaa tells the user before the agent starts.
type notice struct{ url, session, log string }

func readNotice(t *testing.T, screen string) notice {
	t.Helper()
	find := func(what, re string) string {
		m := regexp.MustCompile(re).FindStringSubmatch(screen)
		if m == nil {
			t.Errorf("the %s is not visible when the user can first act", what)
			return ""
		}
		return m[1]
	}
	n := notice{
		url:     find("address of the browser view", `Browser view: +(http://\S+)`),
		session: find("session", `Session: +(\S+)`),
		log:     find("log", `Log: +(/\S+)`),
	}
	find("warning about the context length", `(context length is unknown)`)
	if t.Failed() {
		t.Fatalf("the screen was:\n%s", screen)
	}
	return n
}

// checks: ブラウザ画面のURL、セッション名、ログの場所、警告は、Enterの入力まで画面に見える。待機中のURLには接続できる。エージェントはEnterの入力後に起動する。別の端末の `iaa view` は同じURLを開く。
// spec: UI-1, UI-3
func TestUserFindsTheBrowserView(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		l := newLLM(t, a)
		u := iaa(t, "run", writeConfig(t, a, l, newSite(t), ""))

		// Whichever comes first is where the user can first act.
		n := readNotice(t, u.waitFor(waiting, a.started))
		if _, err := os.Stat(n.log); err != nil {
			t.Error(err)
		}
		time.Sleep(3 * time.Second)
		if s := u.visible(); !strings.Contains(s, waiting) || !strings.Contains(s, n.url) || strings.Contains(s, a.started) {
			t.Fatal("iaa did not wait for the user")
		}
		v, err := openViewer(n.url, viewerPassword(n.url))
		if err != nil {
			t.Fatalf("the visible address does not work: %v", err)
		}
		v.Close()

		u.press("\r")
		u.waitFor(a.started)
		again := iaa(t, "view", n.session)
		if code := again.exit(); code != 0 || !strings.Contains(again.visible(), n.url) {
			t.Errorf("iaa view: exit code %d, or another address", code)
		}
		if b, _ := os.ReadFile(again.opened); string(b) != n.url {
			t.Error("iaa view did not open the address")
		}
	})
}

// checks: 待機中のCtrl-Cにより、エージェントの起動なしで終了する。コンテナなどの資源は残存しない。
// spec: UI-2
func TestUserQuitsBeforeTheAgentStarts(t *testing.T) {
	t.Parallel()
	a := agents[0] // any will do
	u := iaa(t, "run", writeConfig(t, a, newLLM(t, a), newSite(t), ""))
	n := readNotice(t, u.waitFor(waiting, a.started))
	u.press("\x03")
	if u.exit() == 0 {
		t.Error("quitting looks like success")
	}
	if strings.Contains(u.visible(), a.started) {
		t.Error("the agent started")
	}
	if left := leftovers(t, n.session); left != 0 {
		t.Errorf("%d resources left", left)
	}
}

// checks: LLMサーバーの停止中の起動では、接続できない旨が画面に見える。終了コードは0以外である。
// spec: UI-4
func TestUserSeesWhyTheStartFailed(t *testing.T) {
	t.Parallel()
	a := agents[0] // any will do
	l := newLLM(t, a)
	c := writeConfig(t, a, l, newSite(t), "")
	l.Server.Close()
	u := iaa(t, "run", c)
	if u.exit() == 0 || !strings.Contains(u.visible(), "cannot reach the LLM") {
		t.Error("the failure is not explained")
	}
}

// Not parallel: another test's clean could take the leftovers away first.
// checks: `iaa check` の画面に、モデル名、許可URL、ツール、確認モードが見える。`iaa clean` の画面に、削除したセッション数が見える。残存物は実際に消滅する。
// spec: UI-5
func TestUserChecksAndCleans(t *testing.T) {
	a := agents[0] // any will do
	c := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(c, []byte(fmt.Sprintf("[agent]\nname = %q\n[llm]\nbase_url = \"http://host.docker.internal:1/v1\"\nmodel = \"some-model\"\n[browser]\nallowed_urls = [\"https://example.com/docs/*\"]\n%s", a.name, allowClick)), 0o600)
	check := iaa(t, "check", c)
	if code := check.exit(); code != 0 {
		t.Errorf("check: exit code %d", code)
	}
	for _, want := range []string{"some-model", "https://example.com/docs/*", "take_snapshot"} {
		if !strings.Contains(check.visible(), want) {
			t.Errorf("check does not show %q", want)
		}
	}
	if !regexp.MustCompile(`(?m)^ +click +approve$`).MatchString(check.visible()) {
		t.Error("check does not show the mode of click")
	}

	ghost := exec.Command("true")
	ghost.Run()
	id := fmt.Sprint("e2euser", ghost.Process.Pid)
	if out, err := exec.Command("docker", "network", "create", "--internal", "--label", "dev.iaa.session="+id,
		"--label", fmt.Sprint("dev.iaa.pid=", ghost.Process.Pid), "iaa-"+id).CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	clean := iaa(t, "clean")
	if code := clean.exit(); code != 0 || !regexp.MustCompile(`removed [1-9]\d* session`).MatchString(clean.visible()) || leftovers(t, id) != 0 {
		t.Errorf("clean: exit code %d, %d left", code, leftovers(t, id))
	}
}
