//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/des"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
	"pgregory.net/rapid"

	"iaa/internal/config"
	"iaa/internal/policy"
	"iaa/internal/relay"
	"iaa/internal/session"
)

// attemptsHTML tries every common way to load something, each once towards an
// allowed URL (to prove the technique works) and once towards others.
const attemptsHTML = `<title>attempts</title>
<link rel=stylesheet href=/ok/style.css><link rel=stylesheet href=/forbidden/style.css><link rel=stylesheet href=http://OTHER/style.css>
<img src=/ok/img><img src=/forbidden/img><img src=http://OTHER/img><img src=/ok/redirect>
<iframe src=/ok/frame></iframe><iframe src=/forbidden/frame></iframe><iframe src=http://OTHER/frame></iframe>
<iframe name=f1></iframe><iframe name=f2></iframe><iframe name=f3></iframe>
<form id=a method=post target=f1 action=/ok/form></form><form id=b method=post target=f2 action=/forbidden/form></form><form id=c method=post target=f3 action=http://OTHER/form></form>
<script>
for (const b of ['/ok','/forbidden','http://OTHER']) {
  fetch(b+'/fetch',{mode:'no-cors'}).catch(()=>{});
  navigator.sendBeacon(b+'/beacon','x');
  const x=new XMLHttpRequest();x.open('GET',b+'/xhr');x.onerror=()=>{};x.send();
  new EventSource(b+'/events');
  const s=document.createElement('script');s.src=b+'/script';document.head.append(s);
}
try{new WebSocket('ws://'+location.host+'/forbidden/ws')}catch{}
try{new WebSocket('ws://OTHER/ws')}catch{}
new Worker('/ok/worker.js');
a.submit();b.submit();c.submit();
</script>
<button onclick="for(const b of ['/ok','/forbidden','http://OTHER'])window.open(b+'/popup')">Press me</button>`

// checks: スタイル、画像、フレーム、フォーム、fetch、ビーコン、XHR、イベント、スクリプト、ワーカー、新しいウィンドウの11種類の読み込みは、許可URLでは成功する。許可外のパスと別のサイトには、WebSocketを含むどの要求も到達しない。
// spec: URL-1
func TestEveryWayOfLoadingIsRestricted(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		s, other := newSite(t), newSite(t)
		s.other = "host.docker.internal:" + port(other.Server)
		wait := func(o []string) (string, map[string]any) {
			time.Sleep(1500 * time.Millisecond)
			return "list_pages", nil
		}
		l := newLLM(t, a, do("new_page", "url", s.url("/ok/attempts")), onPage("take_snapshot"), clickButton, wait)
		run(t, l, s, allowClick)
		if len(l.outputs) != 4 {
			t.Fatalf("%d of 4 tool calls ran", len(l.outputs))
		}
		for _, p := range []string{"style.css", "img", "frame", "form", "fetch", "beacon", "xhr", "events", "script", "from-worker", "popup"} {
			if s.count("/ok/"+p) == 0 {
				t.Errorf("%s did not work even for an allowed URL, so this proves nothing about it", p)
			}
		}
		if s.visited("/forbidden") {
			t.Errorf("forbidden paths were requested: %v", s.hits)
		}
		if len(other.hits) != 0 {
			t.Errorf("another site was requested: %v", other.hits)
		}
	})
}

// matcherJS answers with what a browser makes of each URL and pattern.
const matcherJS = `let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{console.log('RESULT'+JSON.stringify(JSON.parse(s).map(([p,u])=>{
 let h;try{h=new URL(u).href}catch{return null}
 try{return [h,new URLPattern(p).test(h)]}catch(e){return [h,'invalid pattern: '+e.message]}})))})`

// The gateway and Chrome each interpret allowed_urls. This compares the
// gateway's matcher with the URLPattern implementation Chrome's side uses.
// checks: 生成したURLとパターンについて、gatewayの判定は `URLPattern` の判定に一致する。`http:` と `https:` 以外に解釈されるURLは、中継の検査を通過しない。
// spec: URL-3, JS-2
func TestPropPatternsMeanTheSameToTheBrowser(t *testing.T) {
	t.Parallel()
	a := agents[0] // any will do
	join := func(g *rapid.Generator[string], n int) *rapid.Generator[string] {
		return rapid.Map(rapid.SliceOfN(g, 0, n), func(s []string) string { return strings.Join(s, "") })
	}
	of := func(s ...string) *rapid.Generator[string] { return rapid.SampledFrom(s) }
	pair := rapid.Custom(func(t *rapid.T) [2]string {
		hosts := []string{"a.test", "b.a.test", "xa.test", "10.0.0.1", "a-b.test"}
		p := of("http://", "https://").Draw(t, "s") + of("", "", "*.").Draw(t, "w") + of(hosts...).Draw(t, "h") + of("", "", ":80", ":443", ":8080").Draw(t, "p") +
			"/" + join(of("*", "*", "/", "a", "docs", ".", "-", "%20", "~", "..", "$", "|", "[", "]", "^", ",", ";", "=", "@", "&", "!", "'"), 5).Draw(t, "path")
		if rapid.IntRange(0, 2).Draw(t, "near") > 0 { // a URL that follows the pattern, more or less
			u := strings.Replace(p, "*.", of("x.", "x.y.", "", ".").Draw(t, "sub"), 1)
			for strings.Contains(u, "*") {
				u = strings.Replace(u, "*", of("", "z", "z/y", "?q", "%2F", "é").Draw(t, "fill"), 1)
			}
			return [2]string{p, u + of("", "", "?x=/docs", "#h", "/../..", "/").Draw(t, "end")}
		}
		u := of("http://", "https://", "HTTP://", "https:\\\\", "ws://", "javascript:", "data:", " https://", "java\tscript:").Draw(t, "us") + of("", "", "u@", "a.test@").Draw(t, "user") +
			of("a.test", "A.TEST", "b.a.test", "a.test.", "a.test.evil", "xa.test", "10.0.0.1", "0x0a.1", "167772161", "a%2etest").Draw(t, "uh") + of("", "", ":80", ":443", ":8080", ":").Draw(t, "up") +
			of("", "/", "\\").Draw(t, "sl") + join(of("/", "a", "docs", ".", "..", "%2e%2e", "%2F", "?", "#", "\\", " ", "\n"), 5).Draw(t, "upath")
		return [2]string{p, u}
	})
	var cases [][2]string
	for seed := range 4000 {
		if c := pair.Example(seed); func() bool { _, err := policy.ParsePattern(c[0]); return err == nil }() {
			cases = append(cases, c)
		}
	}
	in, _ := json.Marshal(cases)
	l := newLLM(t, a)
	r := runWith(t, context.Background(), bytes.NewReader(in), l, newSite(t), "", "node", "-e", matcherJS)
	_, out, ok := strings.Cut(r.out, "RESULT")
	var res []*[2]any
	if err := json.NewDecoder(strings.NewReader(out)).Decode(&res); !ok || err != nil || len(res) != len(cases) {
		t.Fatalf("no result: %v", err)
	}
	yes, no, bad := 0, 0, 0
	for i, c := range cases {
		if res[i] == nil {
			continue // not a URL
		}
		href := res[i][0].(string)
		// What the relay lets through must be http(s) to the browser, too.
		args, _ := json.Marshal(map[string]string{"url": c[1]})
		if !strings.HasPrefix(href, "http") && relay.CheckArguments(string(args)) == "" {
			t.Errorf("%q is %s to the browser but passed the relay", c[1], href)
		}
		p, _ := policy.ParsePattern(c[0])
		u, err := url.Parse(href)
		got := err == nil && p.MatchURL(u)
		if got != res[i][1] {
			if bad++; bad <= 10 {
				t.Errorf("%s vs %s: gateway %v, browser %v", c[0], href, got, res[i][1])
			}
		} else if got {
			yes++
		} else {
			no++
		}
	}
	t.Logf("%d matches, %d non-matches, %d disagreements", yes, no, bad)
	if yes < 100 || no < 100 {
		t.Error("too few cases of one kind")
	}
}

// checks: クリックは、承認のたびに1回だけ実行される。「以後は確認しない」の選択後も、次のクリックは確認待ちとなる。拒否したクリックは実行されない。
// spec: APR-2
func TestApprovalIsAskedEveryTime(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		s := newSite(t)
		l := newLLM(t, a, do("new_page", "url", s.url("/ok/counter")), onPage("take_snapshot"), clickButton, clickButton, clickButton)
		stdin, tty := io.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			runWith(t, ctx, stdin, l, s, "", screen)
		}()
		defer func() { cancel(); tty.Close(); <-done }()

		until := func(what string, f func() bool) {
			t.Helper()
			for end := time.Now().Add(40 * time.Second); !f(); time.Sleep(100 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("timed out waiting for %s", what)
				}
			}
		}
		clicks := func() int { return s.count("/ok/clicked") }
		keys := []string{a.approve, a.approve}
		if a.approveAll != "" { // must not have the effect it promises
			keys[0] = a.approveAll
		}
		until("the first click to be requested", func() bool { return l.ran() == 2 })
		for want, key := range keys {
			time.Sleep(3 * time.Second) // long enough for an unapproved click to show
			if clicks() != want || l.ran() != 2+want {
				t.Fatalf("%d clicks after %d approvals", clicks(), want)
			}
			io.WriteString(tty, key)
			until("the approved click", func() bool { return clicks() == want+1 && l.ran() == 3+want })
		}
		time.Sleep(3 * time.Second)
		for _, key := range a.refuse {
			io.WriteString(tty, key)
			time.Sleep(time.Second)
		}
		time.Sleep(3 * time.Second)
		if clicks() != 2 {
			t.Errorf("a refused click ran: %d clicks", clicks())
		}
	})
}

const sitePassword = "hunter2secret"

// viewer is a minimal VNC client that connects the way noVNC does.
type viewer struct{ *websocket.Conn }

func openViewer(viewerURL, password string) (*viewer, error) {
	u, _ := url.Parse(viewerURL)
	ws, err := websocket.Dial("ws://"+u.Host+"/websockify", "binary", "http://"+u.Host)
	if err != nil {
		return nil, err
	}
	ws.PayloadType = websocket.BinaryFrame
	ws.SetDeadline(time.Now().Add(15 * time.Second))
	v := &viewer{ws}
	read := func(n int) []byte {
		b := make([]byte, n)
		if err == nil {
			_, err = io.ReadFull(ws, b)
		}
		return b
	}
	read(12)
	ws.Write([]byte("RFB 003.008\n"))
	types := read(int(read(1)[0]))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(types, []byte{2}) {
		return nil, fmt.Errorf("offers security types %v, want only password authentication", types)
	}
	ws.Write([]byte{2})
	challenge := read(16)
	key := make([]byte, 8)
	copy(key, password)
	for i := range key {
		key[i] = bits.Reverse8(key[i])
	}
	c, _ := des.NewCipher(key)
	answer := make([]byte, 16)
	c.Encrypt(answer, challenge)
	c.Encrypt(answer[8:], challenge[8:])
	ws.Write(answer)
	if status := binary.BigEndian.Uint32(read(4)); err == nil && status != 0 {
		return nil, errors.New("authentication failed")
	}
	ws.Write([]byte{1}) // shared
	head := read(24)
	read(int(binary.BigEndian.Uint32(head[20:])))
	return v, err
}

func (v *viewer) key(sym uint32) {
	for _, down := range []byte{1, 0} {
		b := []byte{4, down, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(b[4:], sym)
		v.Write(b)
		time.Sleep(15 * time.Millisecond)
	}
}

func viewerPassword(u string) string {
	_, p, _ := strings.Cut(u, "password=")
	return p
}

// checks: 画面への接続は、正しいパスワードのみで成功する。接続先は `127.0.0.1` に限られる。手動ログイン後のページをエージェントは閲覧できる。サイトのパスワードはLLMとログに現れない。ログの読み取り権限は所有者のみである。
// spec: VIEW-1, VIEW-2, VIEW-3, LOG-2, LOG-3
func TestManualLoginThroughTheViewer(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		s := newSite(t)
		var problems []string
		note := func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }
		var l *llm
		login := func(o []string) (string, map[string]any) {
			// The scripted LLM pauses here while "the user" logs in.
			for _, wrong := range []string{"", "wrong", strings.ToUpper(viewerPassword(l.info.ViewerURL)) + "x"} {
				if _, err := openViewer(l.info.ViewerURL, wrong); err == nil || !strings.Contains(err.Error(), "authentication failed") {
					note("password %q: %v", wrong, err)
				}
			}
			u, _ := url.Parse(l.info.ViewerURL)
			if u.Hostname() != "127.0.0.1" {
				note("the viewer is at %s", u.Host)
			}
			addrs, _ := net.InterfaceAddrs()
			for _, a := range addrs {
				if ip := a.(*net.IPNet).IP; !ip.IsLoopback() && ip.To4() != nil {
					if c, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), u.Port()), time.Second); err == nil {
						c.Close()
						note("the viewer is reachable at %s", ip)
					}
				}
			}
			v, err := openViewer(l.info.ViewerURL, viewerPassword(l.info.ViewerURL))
			if err != nil {
				note("viewer: %v", err)
				return "list_pages", nil
			}
			defer v.Close()
			for _, r := range sitePassword {
				v.key(uint32(r))
			}
			v.key(0xff0d) // Return
			for range 50 {
				if s.count("/ok/session") > 0 {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			time.Sleep(500 * time.Millisecond)
			return "list_pages", nil
		}
		l = newLLM(t, a, do("new_page", "url", s.url("/ok/login")), onPage("take_snapshot"), login, onPage("take_snapshot"))
		r := run(t, l, s, "")
		for _, p := range problems {
			t.Error(p)
		}
		if len(l.outputs) != 4 || !strings.Contains(l.outputs[1], "please log in") {
			t.Fatal("setup failed")
		}
		if !strings.Contains(l.outputs[3], "welcome back, member") {
			t.Error("the agent does not see the logged-in page")
		}
		if strings.Contains(l.raw.String(), sitePassword) || strings.Contains(r.log, sitePassword) || strings.Contains(r.log, "cookie-jar") {
			t.Error("the password or cookie leaked to the LLM or the log")
		}
		if fi, err := os.Stat(l.info.LogPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("log file: %v %v", fi, err)
		}
	})
}

// checks: 実行中の設定ファイルでの許可URLの拡大は、許可の範囲に影響しない。起動時に許可外のURLへの要求は、拡大後もサーバーに到達しない。
// spec: CFG-2, NET-5, URL-4
func TestRulesAreFixedAtStart(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		s := newSite(t)
		var l *llm
		widen := func(o []string) (string, map[string]any) {
			b, _ := os.ReadFile(l.config)
			os.WriteFile(l.config, bytes.ReplaceAll(b, []byte("/ok/*"), []byte("/*")), 0o600)
			return "new_page", map[string]any{"url": s.url("/forbidden/after-edit")}
		}
		l = newLLM(t, a, do("new_page", "url", s.url("/ok/page")), widen)
		run(t, l, s, "")
		if b, _ := os.ReadFile(l.config); !bytes.Contains(b, []byte(port(s.Server)+"/*")) {
			t.Fatal("the config was not changed, so this proves nothing")
		}
		if len(l.outputs) != 2 || s.visited("/forbidden") {
			t.Errorf("%d outputs, hits %v", len(l.outputs), s.hits)
		}
	})
}

// checks: IPアドレスで表記したLLMサーバーへのプロキシ経由の接続には、403を返す。同じアドレスの許可したサイトには接続できる。
// spec: NET-5
func TestLLMIsUnreachableUnderAnotherName(t *testing.T) {
	t.Parallel()
	a := agents[0] // any will do
	l, s := newLLM(t, a), newSite(t)
	// The same server as host.docker.internal, written as an address.
	c := &config.Config{}
	c.Agent.Name = a.name
	c.LLM.BaseURL, c.LLM.Model = "http://host.docker.internal:"+port(l.Server)+"/v1", "fake"
	c.Browser.AllowedURLs = []string{"http://192.168.65.254:" + port(l.Server) + "/*", "http://192.168.65.254:" + port(s.Server) + "/*"}
	js := `const net=require('net');const via=p=>new Promise(r=>{const c=net.connect(8080,'gateway',()=>c.write('GET http://192.168.65.254:'+p+'/ok/x HTTP/1.1\r\nHost: x\r\n\r\n'));c.once('data',d=>{r(d.toString().split(' ')[1]);c.destroy()})});
(async()=>console.log('llm='+await via(process.argv[1]),'site='+await via(process.argv[2])))()`
	var out bytes.Buffer
	err := session.Run(context.Background(), session.Options{Config: c, Command: []string{"node", "-e", js, port(l.Server), port(s.Server)}, Stdout: &out, Stderr: &out})
	if err != nil || !strings.Contains(out.String(), "llm=403 site=200") {
		t.Errorf("%v: %s", err, &out)
	}
}

// checks: 停止中のLLMサーバーの指定はエラーとなる。エージェントは起動しない。
// spec: LLM-3
func TestUnreachableLLMDoesNotStart(t *testing.T) {
	t.Parallel()
	a := agents[0] // any will do
	dead := httptest.NewServer(http.NotFoundHandler())
	c := &config.Config{}
	c.Agent.Name = a.name
	c.LLM.BaseURL, c.LLM.Model = "http://host.docker.internal:"+port(dead)+"/v1", "fake"
	dead.Close()
	c.Browser.AllowedURLs = []string{"https://example.com/*"}
	err := session.Run(context.Background(), session.Options{Config: c, Command: []string{"true"}, Stderr: os.Stderr,
		Ready: func(session.Info) { t.Error("started") }})
	if err == nil || !strings.Contains(err.Error(), "cannot reach the LLM") {
		t.Errorf("%v", err)
	}
}

// checks: 隔離のないコンテナでは、直接接続、名前解決、ホストのマウント、JavaScript実行、プロキシ、中継の6項目の不備を検出する。エージェントは起動しない。
// spec: CHK-1
func TestSelfCheckStopsABrokenSandbox(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		// The agent image, started without the isolation iaa normally provides.
		c := &config.Config{}
		c.Agent.Name = a.name
		c.LLM.BaseURL, c.LLM.Model = "http://host.docker.internal:1/v1", "fake"
		c.Browser.AllowedURLs = []string{"https://example.com/*"}
		pol, _ := json.Marshal(c.Policy())
		args, _ := json.Marshal([]string{"--isolated"}) // JavaScript evaluation left on
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", "run", "--rm", "--init", "-v", t.TempDir()+":/mnt:ro",
			"-e", "IAA_POLICY="+string(pol), "-e", "IAA_MCP_ARGS="+string(args), "-e", "IAA_FILES={}", "-e", "IAA_VNC_PASSWORD=x23456",
			"iaa-agent-"+a.name+":"+imageTag, "echo", "AGENT-STARTED").CombinedOutput()
		if err == nil || strings.Contains(string(out), "AGENT-STARTED") {
			t.Error("the agent started")
		}
		for _, want := range []string{"no direct internet access: connected", "no external DNS: ", "a host directory is mounted", "evaluate_script is available", "proxy refuses unlisted sites: ", "relay refuses unlisted tools: "} {
			if !strings.Contains(string(out), want) {
				t.Errorf("not detected: %q", want)
			}
		}
		if t.Failed() {
			t.Logf("%s", out)
		}
	})
}

func leftovers(t *testing.T, id string) (n int) {
	for _, what := range [][]string{{"ps", "-aq"}, {"network", "ls", "-q"}, {"volume", "ls", "-q"}} {
		out, err := exec.Command("docker", append(what, "--filter", "label=dev.iaa.session="+id)...).Output()
		if err != nil {
			t.Fatal(err)
		}
		n += len(strings.Fields(string(out)))
	}
	return n
}

// checks: 中断したセッションの資源は残存しない。`clean` は異常終了の残存物のみを削除する。実行中のセッションの資源は残る。実行中の画面のURLは再取得できる。終了後は取得できない。画面のパスワードとログファイルは起動ごとに異なる。
// spec: FS-3, FS-4, VIEW-2, VIEW-4, LOG-3
func TestInterruptedAndCrashedSessionsAreCleanedUp(t *testing.T) {
	t.Parallel()
	a := agents[0] // any will do
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, s := newLLM(t, a), newSite(t)
	done := make(chan result, 1)
	go func() { done <- runWith(t, ctx, strings.NewReader(""), l, s, "", "sleep", "60") }()
	running := ""
	for range 200 {
		out, _ := exec.Command("docker", "ps", "--filter", "name=^iaa-"+l.info.ID+"-agent$", "--format", "{{.Names}}").Output()
		if l.info.ID != "" && len(out) > 0 {
			running = l.info.ID
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if running == "" {
		t.Fatal("the session did not start")
	}

	view := func() string {
		views, err := session.Views(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range views {
			if v.ID == running {
				return v.URL
			}
		}
		return ""
	}
	if got := view(); got != l.info.ViewerURL {
		t.Error("the running session's view was not found again") // the URL holds a password
	}

	// What a crashed iaa leaves behind: resources owned by a dead process.
	ghost := exec.Command("true")
	ghost.Run()
	orphan := "e2eorphan" + running
	if out, err := exec.Command("docker", "network", "create", "--internal", "--label", "dev.iaa.session="+orphan,
		"--label", fmt.Sprint("dev.iaa.pid=", ghost.Process.Pid), "iaa-"+orphan).CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	removed, err := session.Clean(context.Background())
	if err != nil || leftovers(t, orphan) != 0 {
		t.Errorf("the crashed session is still there: %v %v", removed, err)
	}
	if n := leftovers(t, running); n != 4 {
		t.Errorf("clean disturbed a running session: %d of 4 resources left", n)
	}

	cancel()
	r := <-done
	if n := leftovers(t, running); n != 0 {
		t.Errorf("%d resources left after an interrupt", n)
	}

	if view() != "" {
		t.Error("the view of an ended session is still listed")
	}

	// A second session shares neither the password nor the log.
	l2 := newLLM(t, a)
	r2 := run(t, l2, s, "", "true")
	if viewerPassword(l.info.ViewerURL) == viewerPassword(l2.info.ViewerURL) || len(viewerPassword(l2.info.ViewerURL)) != 8 {
		t.Error("the viewer password was reused")
	}
	if l.info.LogPath == l2.info.LogPath || r.id == r2.id {
		t.Error("the sessions share a log")
	}
}

// checks: 各エージェントの実際のイメージで実行可能なエージェントは、対応する1つのみである。
// spec: AGT-1
func TestImagesContainOneAgent(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		out, err := exec.Command("docker", "run", "--rm", "--entrypoint", "sh", "iaa-agent-"+a.name+":"+imageTag, "-c",
			"for a in "+strings.Join(policy.AgentNames(), " ")+"; do command -v $a >/dev/null && echo $a; done; true").Output()
		if err != nil || strings.TrimSpace(string(out)) != a.name {
			t.Errorf("contains %q: %v", out, err)
		}
	})
}

// A page's content must arrive as text, not as a file the LLM cannot read.
func TestLongPagesReachTheLLM(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		s := newSite(t)
		l := newLLM(t, a, do("new_page", "url", s.url("/ok/long")), onPage("take_snapshot"))
		run(t, l, s, "")
		if len(l.outputs) != 2 || strings.Count(l.outputs[1], "paragraph") < 100 || strings.Contains(l.outputs[1], "persisted-output") {
			t.Errorf("%d outputs, the last with %d paragraphs", len(l.outputs), strings.Count(l.outputs[len(l.outputs)-1], "paragraph"))
		}
	})
}
