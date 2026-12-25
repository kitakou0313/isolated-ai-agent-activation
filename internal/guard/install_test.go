package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// checks: 設定ファイルの書き込み先はホームディレクトリの内側に限られる。外側のパスはエラーとなる。書き込んだファイルの権限は所有者のみである。
// spec: FS-2
func TestInstallWritesOnlyBelowHome(t *testing.T) {
	home := t.TempDir()
	good, _ := json.Marshal(map[string]string{".claude.json": "a", ".codex/config.toml": "b"})
	if err := installFiles(home, string(good)); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{".claude.json": "a", ".codex/config.toml": "b"} {
		p := filepath.Join(home, f)
		b, err := os.ReadFile(p)
		if err != nil || string(b) != want {
			t.Errorf("%s: %q %v", f, b, err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, fi, err)
		}
	}
	for _, bad := range []string{`{"../x":""}`, `{"/etc/x":""}`, `{"":""}`, `nope`} {
		if installFiles(home, bad) == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}
