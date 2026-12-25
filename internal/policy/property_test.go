package policy

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Small pools make near misses likely; uniformly random hosts never collide.
var (
	hosts  = rapid.SampledFrom([]string{"a.test", "b.a.test", "c.b.a.test", "xa.test", "a.test.evil", "a.testx", "a"})
	pieces = rapid.SampledFrom([]string{"/", "a", "ab", ".", "-", "docs", "%2F", "%2e%2e", "..", "~", "|", "^"})
)

type parts struct {
	scheme, host, path string
	wild               bool
	port               int
}

func genParts(t *rapid.T) (parts, string) {
	p := parts{
		scheme: rapid.SampledFrom([]string{"http", "https"}).Draw(t, "scheme"),
		host:   rapid.SampledFrom([]string{"a.test", "b.a.test", "xa.test"}).Draw(t, "host"),
		wild:   rapid.Bool().Draw(t, "wild"),
		port:   rapid.SampledFrom([]int{0, 80, 443, 8080}).Draw(t, "port"),
		path:   "/" + strings.Join(rapid.SliceOfN(rapid.SampledFrom([]string{"/", "a", "ab", ".", "-", "docs", "%2F", "%2e%2e", "..", "~", "*", "*"}), 0, 5).Draw(t, "path"), ""),
	}
	s := p.scheme + "://"
	if p.wild {
		s += "*."
	}
	s += p.host
	if p.port != 0 {
		s += fmt.Sprint(":", p.port)
	}
	return p, s + p.path
}

func defaultPort(scheme string, port int) int {
	if port != 0 {
		return port
	}
	return map[string]int{"http": 80, "https": 443}[scheme]
}

func dotSegment(path string) bool {
	for _, s := range strings.Split(strings.ReplaceAll(path, "*", "/"), "/") {
		if s == "." || s == ".." || s == "%2e%2e" {
			return true
		}
	}
	return false
}

// glob is a second, regexp-free implementation of path matching.
func glob(pat, s string) bool {
	if pat == "" {
		return s == ""
	}
	if pat[0] == '*' {
		return glob(pat[1:], s) || (s != "" && glob(pat, s[1:]))
	}
	return s != "" && pat[0] == s[0] && glob(pat[1:], s[1:])
}

// checks: 生成したURLとパターンの照合結果は、別に実装した照合処理の結果に一致する。一致したURLのホストとポートは、プロキシの規則でも許可される。
// spec: URL-1, URL-3, NET-3
func TestPropMatchURLAgreesWithReference(t *testing.T) {
	matched := 0
	rapid.Check(t, func(t *rapid.T) {
		want, raw := genParts(t)
		p, err := ParsePattern(raw)
		if dotSegment(want.path) {
			if err == nil {
				t.Fatalf("%q was accepted", raw)
			}
			return
		}
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		scheme := rapid.SampledFrom([]string{"http", "https"}).Draw(t, "uscheme")
		host := hosts.Draw(t, "uhost")
		port := rapid.SampledFrom([]int{0, 80, 443, 8080}).Draw(t, "uport")
		path := "/" + strings.Join(rapid.SliceOfN(pieces, 0, 5).Draw(t, "upath"), "")
		if rapid.Bool().Draw(t, "same") { // start from the pattern so matches are common
			scheme, host, port = want.scheme, want.host, want.port
			if want.wild {
				host = "x." + host
			}
			path = strings.ReplaceAll(want.path, "*", rapid.SampledFrom([]string{"", "z", "z/y"}).Draw(t, "fill"))
			// Then change at most one thing, so each comparison matters.
			switch rapid.IntRange(0, 5).Draw(t, "change") {
			case 0:
				scheme = map[string]string{"http": "https", "https": "http"}[scheme]
				port = defaultPort(want.scheme, want.port)
			case 1:
				host = "x" + host
			case 2:
				port = 8081
			case 3:
				path = "/x" + path
			case 4:
				path += "x"
			}
		}
		us := scheme + "://" + host
		if port != 0 {
			us += fmt.Sprint(":", port)
		}
		u, err := url.Parse(us + path + rapid.SampledFrom([]string{"", "?q=/docs", "#f"}).Draw(t, "tail"))
		if err != nil {
			t.Skip()
		}
		hostOK := host == want.host
		if want.wild {
			hostOK = len(host) > len(want.host)+1 && host[len(host)-len(want.host)-1:] == "."+want.host
		}
		ok := scheme == want.scheme && hostOK &&
			defaultPort(scheme, port) == defaultPort(want.scheme, want.port) && glob(want.path, path)
		if got := p.MatchURL(u); got != ok {
			t.Fatalf("%s vs %s: got %v, want %v", raw, u, got, ok)
		}
		if ok {
			matched++
			if !p.MatchHost(host, defaultPort(scheme, port)) {
				t.Fatalf("%s: the proxy would refuse %s, which Chrome allows", raw, u)
			}
		}
	})
	if matched == 0 {
		t.Error("no matching case was generated, so this proves little")
	}
}

// checks: 任意の文字列から受理したパターンは、具体的なホスト名と有効なポートを持つ。ループバックと最上位ドメイン全体は含まれない。
// spec: URL-2, CFG-1
func TestPropAcceptedPatternsAreNarrow(t *testing.T) {
	char := rapid.SampledFrom([]rune("ab.*:/@[]?#()+{}\\ 0127%-_Aé\x00\n"))
	accepted := 0
	rapid.Check(t, func(t *rapid.T) {
		s := rapid.SampledFrom([]string{"", "http://", "https://", "https://*.", "*://", "http://127.0.0.1", "http://localhost"}).Draw(t, "prefix") +
			rapid.StringOfN(char, 0, 12, -1).Draw(t, "rest") + rapid.SampledFrom([]string{"", "/", "/*"}).Draw(t, "suffix")
		p, err := ParsePattern(s)
		if err != nil {
			return
		}
		accepted++
		if p.Host == "" || strings.ContainsAny(p.Host, "*@:[]/\x00\n ") || p.Port < 1 || p.Port > 65535 ||
			(p.Wildcard && !strings.Contains(p.Host, ".")) || p.Host == "localhost" || (strings.HasPrefix(p.Host, "127.") && strings.Trim(p.Host, "0123456789.") == "") {
			t.Fatalf("%q was accepted as %+v", s, p)
		}
	})
	if accepted == 0 {
		t.Error("nothing was accepted, so this proves little")
	}
}

// checks: 許可の判定結果は、設定した一覧に含まれるツールのみ「許可」となる。シェルやJavaScript実行を含む一覧は、検証エラーとなる。
// spec: TOOL-1, TOOL-4
func TestPropOnlyListedToolsAreAllowed(t *testing.T) {
	var names []string
	for n := range BrowserTools {
		names = append(names, n)
	}
	names = append(names, "update_plan", "request_user_input", "exec_command", "evaluate_script", "apply_patch", "")
	slices.Sort(names)
	name := rapid.SampledFrom(names)
	allowed, denied := 0, 0
	rapid.Check(t, func(t *rapid.T) {
		// Mostly valid lists: with an invalid entry there is nothing to check.
		pick := func(label string, valid ...string) []string {
			if rapid.IntRange(0, 4).Draw(t, label+" invalid") == 0 {
				return rapid.SliceOf(name).Draw(t, label)
			}
			return rapid.SliceOf(rapid.SampledFrom(valid)).Draw(t, label)
		}
		p := Policy{Agent: Codex, LLMBaseURL: "http://x/v1", Model: "m", AllowedURLs: []string{"https://a.test/*"},
			BrowserTools: pick("browser", "click", "fill", "hover"), BuiltinTools: pick("builtin", "update_plan", "request_user_input")}
		if p.Validate() != nil {
			return
		}
		for _, n := range append(p.BrowserTools, p.BuiltinTools...) {
			if slices.Contains([]string{"exec_command", "evaluate_script", "apply_patch", ""}, n) {
				t.Fatalf("%q passed validation", n)
			}
		}
		tool := Tool{Browser: rapid.Bool().Draw(t, "from browser"),
			Name: rapid.OneOf(name, rapid.SampledFrom([]string{"click", "fill", "update_plan", "request_user_input"})).Draw(t, "name")}
		list := p.BuiltinTools
		if tool.Browser {
			list = p.BrowserTools
		}
		want := slices.Contains(list, tool.Name)
		if got := p.Allows(tool); got != want {
			t.Fatalf("Allows(%v) = %v with %+v", tool, got, p)
		}
		if want {
			allowed++
		} else {
			denied++
		}
	})
	if allowed == 0 || denied == 0 {
		t.Errorf("%d allowed and %d denied; both should occur", allowed, denied)
	}
}
