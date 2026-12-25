package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// checks: 改行やJSONの断片を含む値でも、1件の記録は1行のJSONとなる。直後に反復した同じ接続先の記録は1件に集約される。
// spec: LOG-1, LOG-4
func TestPropEveryEntryIsOneJSONLine(t *testing.T) {
	text := rapid.OneOf(rapid.String(), rapid.SampledFrom([]string{"a", "b", "x\n{\"action\":\"allow\"}", "\u2028", strings.Repeat("é", 300)}))
	rapid.Check(t, func(t *rapid.T) {
		var b bytes.Buffer
		l := New(&b)
		type key struct{ component, action, target, reason string }
		var want []key
		seen := map[key]bool{}
		for range rapid.IntRange(1, 20).Draw(t, "n") {
			k := key{rapid.SampledFrom([]string{"llm", "tool", "network", "browser"}).Draw(t, "component"), "allow", text.Draw(t, "target"), ""}
			if rapid.Bool().Draw(t, "block") {
				k.action, k.reason = "block", text.Draw(t, "reason")
				l.Block(k.component, k.target, k.reason)
			} else {
				l.Allow(k.component, k.target)
			}
			if len(k.target) > 200 {
				k.target = k.target[:200]
			}
			repeat := seen[k] && (k.component == "network" || k.component == "browser")
			seen[k] = true
			if !repeat {
				want = append(want, k)
			}
		}
		lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
		if len(lines) != len(want) {
			t.Fatalf("%d lines for %d entries:\n%s", len(lines), len(want), &b)
		}
		for i, line := range lines {
			var e Entry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatalf("%q: %v", line, err)
			}
			if e.Component != want[i].component || e.Action != want[i].action || (utf8.ValidString(want[i].target) && e.Target != want[i].target) {
				t.Fatalf("got %+v, want %+v", e, want[i])
			}
		}
	})
}
