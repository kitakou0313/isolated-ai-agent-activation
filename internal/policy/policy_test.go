package policy

import (
	"net/url"
	"testing"
)

// checks: 全サイト、ループバックの各種表記、公開サフィックス、解釈が分かれる記法を含むURLパターンは拒否する。
// spec: URL-2, CFG-1
func TestParsePatternRejects(t *testing.T) {
	for _, s := range []string{
		"https://*/*", "*://example.com/*", "https://*.com/*x?", "https://*.localhost/*", "https://*com/*",
		"https://ex*mple.com/*", "https://example.com", "example.com/*", "file:///etc/*", "https://example.com:*/*",
		"https://localhost/*", "http://127.0.0.1/*", "http://127.0.0.2:80/*", "https://example.com/:id", "https://example.com/(.*)",
		"https://user@example.com/*", "https://EXAMPLE.com/*", "https://[::1]/*", "https:///*", "https://a..b/*", "",
		"https://example.com/a/../b", "https://example.com/%2E%2e/*", "http://127.1/*", "http://0x7f.1/*", "http://2130706433/*", "http://127.0.0.01/*", "https://*.1/*",
		"https://example.com/.", "https://example.com/..*", "https://example.com/a/.*", "https://example.com/^a", "https://example.com/a|b", "https://example.com/é",
	} {
		if _, err := ParsePattern(s); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}

// checks: スキーム、ホスト、ポート、パスのいずれかが異なるURLは、パターンに一致しない。類似ドメインと利用者情報による偽装も一致しない。
// spec: URL-1, URL-3
func TestMatchURL(t *testing.T) {
	for _, c := range []struct {
		pattern, url string
		want         bool
	}{
		{"https://example.com/docs/*", "https://example.com/docs/a?q=1", true},
		{"https://example.com/docs/*", "https://example.com/docs", false},
		{"https://example.com/docs/*", "https://example.com/private", false},
		{"https://example.com/docs/*", "http://example.com/docs/a", false},
		{"https://example.com/docs/*", "https://example.com:8443/docs/a", false},
		{"https://example.com/docs/*", "https://example.com.evil.test/docs/a", false},
		{"https://example.com/docs/*", "https://evil.test/https://example.com/docs/a", false},
		{"https://example.com/docs/*", "https://example.com@evil.test/docs/a", false},
		{"https://*.example.com/*", "https://a.b.example.com/", true},
		{"https://*.example.com/*", "https://example.com/", false},
		{"https://*.example.com/*", "https://badexample.com/", false},
		{"http://host.docker.internal:3000/*", "http://host.docker.internal:3000/x", true},
		{"https://example.com/a.c", "https://example.com/abc", false},
	} {
		p, err := ParsePattern(c.pattern)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(c.url)
		if got := p.MatchURL(u); got != c.want {
			t.Errorf("%s vs %s = %v", c.pattern, c.url, got)
		}
	}
}

// checks: JavaScript実行、ファイル送信、シェル、ファイル編集などのツールを含む許可規則は、検証エラーとなる。ブラウザ用の許可は、同名の別のツールには適用されない。
// spec: TOOL-4, JS-1
func TestDangerousToolsCannotBeAllowed(t *testing.T) {
	base := Policy{Agent: Codex, LLMBaseURL: "http://x/v1", Model: "m", AllowedURLs: []string{"https://example.com/*"}}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"evaluate_script", "set_logpoints", "open_devtools", "upload_file", "mock_network", "install_extension", "nonsense"} {
		p := base
		p.BrowserTools = []string{n}
		if p.Validate() == nil {
			t.Errorf("browser tool %s accepted", n)
		}
	}
	for _, n := range []string{"exec_command", "shell", "apply_patch", "view_image", "web_search", "spawn_agent"} {
		p := base
		p.BuiltinTools = []string{n}
		if p.Validate() == nil {
			t.Errorf("built-in tool %s accepted", n)
		}
	}
	// A tool allowed in the browser is not allowed under another namespace.
	base.BrowserTools = []string{"click"}
	if base.Allows(Tool{Name: "click"}) || !base.Allows(Tool{Browser: true, Name: "click"}) {
		t.Error("namespace is not respected")
	}
}
