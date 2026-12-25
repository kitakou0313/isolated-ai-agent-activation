package main

import (
	"strings"
	"testing"

	"iaa/internal/session"
)

// checks: 1つのセッションの起動中は、名前の指定なしで画面を選択できる。複数の起動中は、名前の指定が必要である。該当なしと未知の名前はエラーとなる。
// spec: VIEW-4
func TestPickView(t *testing.T) {
	a, b := session.View{ID: "aaa", URL: "http://a"}, session.View{ID: "bbb", URL: "http://b"}
	for _, c := range []struct {
		name  string
		views []session.View
		id    string
		want  session.View
		err   string
	}{
		{"the only session", []session.View{a}, "", a, ""},
		{"by ID", []session.View{a, b}, "bbb", b, ""},
		{"none running", nil, "", session.View{}, "no session is running"},
		{"unknown ID", []session.View{a}, "ccc", session.View{}, "ccc"},
		{"ambiguous", []session.View{a, b}, "", session.View{}, "aaa, bbb"},
	} {
		got, err := pickView(c.views, c.id)
		if got != c.want || (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: %v, %v", c.name, got, err)
		}
	}
}
