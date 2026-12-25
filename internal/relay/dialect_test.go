package relay

import (
	"bytes"
	"net/http"
	"testing"

	"iaa/internal/policy"
)

// checks: すべてのエージェントに、LLMとの通信形式の実装が1つずつ存在する。未知のエージェントの実装は存在しない。
// spec: AGT-1
func TestEveryAgentHasADialect(t *testing.T) {
	for _, name := range policy.AgentNames() {
		if dialects[name] == nil {
			t.Errorf("%s has none", name)
		}
	}
	if len(dialects) != len(policy.Agents) {
		t.Error("there is a dialect for an unknown agent")
	}
}

// The self-check relies on this to tell a working relay from a broken one.
// checks: 起動時の検査用の要求のうち、中継は正しい要求のみをLLMに転送する。別のモデルと許可外のツールを含む要求は拒否する。
// spec: CHK-1, TOOL-2, LLM-2
func TestProbesAreRefusedOnlyWhenTheyShouldBe(t *testing.T) {
	for _, name := range policy.AgentNames() {
		if dialects[name] == nil {
			continue
		}
		p := *testPolicy
		p.Agent, p.BuiltinTools = name, nil
		reached := false
		r, _ := newRelayWith(&p, func(*http.Request) (*http.Response, error) {
			reached = true
			return events(bytes.NewReader(nil)), nil
		})
		for _, c := range []struct {
			model string
			tools []policy.Tool
			ok    bool
		}{
			{"m", nil, true},
			{"other", nil, false},
			{"m", []policy.Tool{{Name: "iaa_selfcheck"}}, false},
		} {
			reached = false
			path, body := Probe(name, c.model, c.tools...)
			if w := post(r, body); path != "/v1"+r.dialect.path() || reached != c.ok || (w.Code == 200) != c.ok {
				t.Errorf("%s %v: %d %s", name, c, w.Code, w.Body)
			}
		}
	}
}
