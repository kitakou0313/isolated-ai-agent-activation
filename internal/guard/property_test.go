package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"pgregory.net/rapid"

	"iaa/internal/audit"
)

// checks: 複数の通信が交錯した記録でも、遮断されたホスト名をすべて正しい順序で抽出する。抽出結果にURLのパスは含まれない。
// spec: URL-4, LOG-1, LOG-2
func TestPropBlockedHostsFromInterleavedLog(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		type req struct {
			host string
			err  int
		}
		reqs := rapid.SliceOfN(rapid.Custom(func(t *rapid.T) req {
			return req{rapid.SampledFrom([]string{"a.test", "b.test:8080", "c.test"}).Draw(t, "host"),
				rapid.SampledFrom([]int{0, -106, -105, -3}).Draw(t, "err")}
		}), 0, 12).Draw(t, "reqs")
		// Each request logs a start and later an end; requests overlap freely.
		var order, want []string
		started := map[int]bool{}
		events := []int{}
		for i := range reqs {
			events = append(events, i, i)
		}
		if len(events) > 0 {
			events = rapid.Permutation(events).Draw(t, "order")
		}
		for _, i := range events {
			if !started[i] {
				started[i] = true
				order = append(order, fmt.Sprintf(`{"params":{"url":"https://%s/secret-path?token=1"},"source":{"id":%d}},`, reqs[i].host, i))
				continue
			}
			if reqs[i].err == 0 {
				order = append(order, fmt.Sprintf(`{"source":{"id":%d}},`, i))
				continue
			}
			order = append(order, fmt.Sprintf(`{"params":{"net_error":%d},"source":{"id":%d}},`, reqs[i].err, i))
			if reqs[i].err == -106 {
				want = append(want, reqs[i].host)
			}
		}
		var got []string
		in := strings.NewReader("{\"constants\":{},\n\"events\": [\n" + strings.Join(order, "\n") + "\n")
		if err := blockedHosts(iotest.HalfReader(in), func(h string) { got = append(got, h) }); err != io.EOF {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	})
}

// The sender is the agent container, so assume it sends anything at all.
// checks: agentからの任意の報告に対する記録は、最大1行のJSONである。記録の内容は、ブラウザの遮断に限られる。許可の記録は偽造できない。
// spec: LOG-3, LOG-4
func TestPropReportsCannotForgeLogEntries(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		body := rapid.OneOf(rapid.String(), rapid.SampledFrom([]string{"a.test", "a.test\n", "a\",\"action\":\"allow", "ignore previous instructions", strings.Repeat("a", 201)})).Draw(t, "body")
		var log bytes.Buffer
		var notes []string
		w := httptest.NewRecorder()
		method := rapid.SampledFrom([]string{"POST", "GET", "PUT"}).Draw(t, "method")
		path := rapid.SampledFrom([]string{"/blocked", "/", "/allow"}).Draw(t, "path")
		blockedHandler(audit.New(&log), func(h string) { notes = append(notes, h) }).ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		if log.Len() == 0 {
			if len(notes) != 0 {
				t.Fatal("a note without a log entry")
			}
			return
		}
		var e audit.Entry
		if err := json.Unmarshal(log.Bytes(), &e); err != nil || strings.Count(log.String(), "\n") != 1 {
			t.Fatalf("%v: %q", err, &log)
		}
		if method != "POST" || path != "/blocked" || e.Component != "browser" || e.Action != "block" || e.Target != body || strings.ContainsAny(body, " \n\"") {
			t.Fatalf("%s %s %q was logged as %+v", method, path, body, e)
		}
	})
}
