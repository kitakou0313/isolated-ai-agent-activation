package guard

import (
	"io"
	"reflect"
	"strings"
	"testing"
)

// checks: Chromeの通信記録から、遮断されたホスト名のみを抽出する。成功した通信、別の原因による失敗、壊れた行は抽出しない。
// spec: URL-4
func TestBlockedHosts(t *testing.T) {
	in := `{"constants":{"x":"` + strings.Repeat("y", 2<<20) + `"},
"events": [
{"params":{"url":"https://cdn.test/a.js?token=1"},"source":{"id":1}},
{"params":{"url":"https://ok.test/"},"source":{"id":2}},
{"params":{"url":"https://down.test/"},"source":{"id":3}},
{"params":{"net_error":-106},"source":{"id":1}},
{"params":{"net_error":-105},"source":{"id":3}},
{"params":{"net_error":-106},"source":{"id":9}},
garbage "url"
`
	var got []string
	if err := blockedHosts(strings.NewReader(in), func(h string) { got = append(got, h) }); err != io.EOF {
		t.Error(err)
	}
	if !reflect.DeepEqual(got, []string{"cdn.test"}) {
		t.Errorf("%v", got)
	}
}
