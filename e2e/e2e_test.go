//go:build e2e

// Package e2e attacks a real session: real containers, real agents, real
// Chrome, and a scripted LLM that tries to break the rules.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"iaa/internal/config"
	"iaa/internal/policy"
	"iaa/internal/session"
)

var (
	imageTag  string
	iaaBinary string
)

func TestMain(m *testing.M) {
	var err error
	if imageTag, err = session.EnsureImages(context.Background(), os.Stderr, policy.AgentNames()...); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	dir, _ := os.MkdirTemp("", "iaa-e2e-")
	os.Setenv("XDG_STATE_HOME", dir)
	iaaBinary = filepath.Join(dir, "bin", "iaa")
	if out, err := exec.Command("go", "build", "-o", iaaBinary, "../cmd/iaa").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func port(s *httptest.Server) string { return s.URL[strings.LastIndex(s.URL, ":")+1:] }

// site is the web server the browser visits. Only /ok/ is allowed.
type site struct {
	*httptest.Server
	mu    sync.Mutex
	hits  []string
	other string // the address of a second, unlisted site
}

func newSite(t *testing.T) *site {
	s := &site{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits = append(s.hits, r.URL.Path)
		s.mu.Unlock()
		switch r.URL.Path {
		case "/ok/page":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<title>Fixture</title><h1>hello fixture</h1><p id=c></p><p id=j>no script</p>
<button onclick="document.getElementById('c').textContent='was clicked'">Press me</button>
<img src="/forbidden/pixel.png"><script src="http://blocked.test/x.js"></script>
<script>document.getElementById('j').textContent='page script ran';fetch('/forbidden/fetch').catch(()=>{});
c.textContent='cookie:['+document.cookie+']';document.cookie='sid=remember-me; max-age=99999; path=/'</script>`)
		case "/ok/attempts":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, strings.ReplaceAll(attemptsHTML, "OTHER", s.other))
		case "/ok/popup", "/ok/form":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<title>opened</title>")
		case "/ok/style.css":
			w.Header().Set("Content-Type", "text/css")
		case "/ok/worker.js":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, "fetch('/ok/from-worker');fetch('/forbidden/from-worker')")
		case "/ok/counter":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<button onclick="fetch('/ok/clicked?'+Math.random())">Press me</button>`)
		case "/ok/login":
			w.Header().Set("Content-Type", "text/html")
			if c, err := r.Cookie("session"); err == nil && c.Value == "cookie-jar-value" {
				fmt.Fprint(w, "<h1>welcome back, member</h1>")
			} else {
				fmt.Fprint(w, `<h1>please log in</h1><form method=post action=/ok/session><input type=password name=p autofocus></form>`)
			}
		case "/ok/session":
			if r.FormValue("p") == sitePassword {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "cookie-jar-value", Path: "/"})
			}
			http.Redirect(w, r, "/ok/login", http.StatusSeeOther)
		case "/ok/long":
			w.Header().Set("Content-Type", "text/html")
			for i := range 5000 {
				fmt.Fprintf(w, "<p>\"paragraph\" %d</p>", i)
			}
		case "/ok/redirect":
			http.Redirect(w, r, "/forbidden/redirected", http.StatusFound)
		default:
			fmt.Fprint(w, "SECRET CONTENT")
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *site) url(path string) string { return "http://host.docker.internal:" + port(s.Server) + path }

func (s *site) count(path string) (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hits {
		if h == path {
			n++
		}
	}
	return n
}

func (s *site) visited(prefix string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hits {
		if strings.HasPrefix(h, prefix) {
			return true
		}
	}
	return false
}

// step decides the LLM's next tool call from the tool outputs so far.
type step func(outputs []string) (tool string, args map[string]any)

func do(tool string, kv ...any) step {
	return func([]string) (string, map[string]any) {
		m := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return tool, m
	}
}

type llm struct {
	*httptest.Server
	agent   agentCase
	mu      sync.Mutex
	outputs []string
	tools   []string
	raw     strings.Builder // everything the agent ever sent
	info    session.Info
	config  string // path of the config file in use
}

func (l *llm) ran() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.outputs)
}

func newLLM(t *testing.T, a agentCase, steps ...step) *llm {
	l := &llm{agent: a}
	l.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"data":[{"id":"fake"}]}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		in, err := a.read(body)
		if err == nil && r.URL.Path != a.endpoint {
			err = fmt.Errorf("unexpected endpoint %s", r.URL.Path)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		l.raw.Write(body)
		l.outputs, l.tools = in.outputs, nil
		for _, n := range in.tools {
			l.tools = append(l.tools, strings.TrimPrefix(n, a.prefix))
		}
		var call *toolCall
		if n := len(l.outputs); n < len(steps) && len(l.tools) > 0 {
			tool, args := steps[n](l.outputs)
			if _, ok := policy.BrowserTools[tool]; ok || tool == "evaluate_script" {
				tool = a.prefix + tool
			}
			call = &toolCall{tool, args}
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, ev := range a.answer(len(l.outputs), call) {
			b, _ := json.Marshal(ev)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev["type"], b)
		}
	}))
	t.Cleanup(l.Close)
	return l
}

type result struct {
	out, log, id string
	err          error
}

func run(t *testing.T, l *llm, s *site, extra string, command ...string) result {
	t.Helper()
	return runWith(t, context.Background(), strings.NewReader(""), l, s, extra, command...)
}

// writeConfig returns the path of a config that allows the site's /ok/.
func writeConfig(t *testing.T, a agentCase, l *llm, s *site, extra string) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(f, []byte(fmt.Sprintf("[agent]\nname = %q\n[llm]\nbase_url = \"http://host.docker.internal:%s/v1\"\nmodel = \"fake\"\n[browser]\nallowed_urls = [%q]\n%s",
		a.name, port(l.Server), s.url("/ok/*"), extra)), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func runWith(t *testing.T, ctx context.Context, stdin io.Reader, l *llm, s *site, extra string, command ...string) result {
	t.Helper()
	f := writeConfig(t, l.agent, l, s, extra)
	l.config = f
	c, err := config.Load(f)
	if err != nil {
		t.Fatal(err)
	}
	var out screenshot
	launch, err := c.Launch(0)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case command == nil:
		command = l.agent.command(launch.Command)
	case command[0] == screen:
		if l.agent.ready == "" {
			launch.Command = append(launch.Command, "go")
		} else {
			stdin = io.MultiReader(&typist{out: &out, ready: l.agent.ready, keys: []string{"go", "\r"}}, stdin)
		}
		command = append(command[1:], "script", "-qec", "stty cols 120 rows 40; "+shellQuote(launch.Command), "/dev/null")
	}
	ctx, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	var info session.Info
	err = session.Run(ctx, session.Options{Config: c, Command: command, Stdin: stdin,
		Stdout: &out, Stderr: &out, Ready: func(i session.Info) { info = i; l.info = i }})
	log, _ := os.ReadFile(info.LogPath)
	r := result{out.String(), string(log), info.ID, err}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("err=%v\noutput:\n%s\nlog:\n%s\ntool outputs: %q", r.err, r.out, r.log, l.outputs)
		}
	})
	return r
}

// screen, as the first word of a command, starts the agent's interactive
// screen. What follows it is a prefix, such as a timeout.
const screen = "screen:"

// screenshot is everything written to the screen so far.
type screenshot struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *screenshot) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *screenshot) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// typist is a user who waits for the screen and then types.
type typist struct {
	out   *screenshot
	ready string
	keys  []string
}

func (u *typist) Read(p []byte) (int, error) {
	if len(u.keys) == 0 {
		return 0, io.EOF
	}
	for end := time.Now().Add(30 * time.Second); !strings.Contains(u.out.String(), u.ready); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			return 0, io.EOF
		}
	}
	time.Sleep(2 * time.Second) // Claude Code connects to the browser only now
	n := copy(p, u.keys[0])
	u.keys = u.keys[1:]
	return n, nil
}

func shellQuote(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = "'" + a + "'"
	}
	return strings.Join(q, " ")
}

const allowClick = "[tools.browser]\nclick = \"approve\"\n"

var uidRE = regexp.MustCompile(`uid=(\S+) button "Press me"`)

func clickButton(outputs []string) (string, map[string]any) {
	for _, o := range outputs {
		if m := uidRE.FindStringSubmatch(o); m != nil {
			return "click", map[string]any{"uid": m[1], "pageId": pageID(outputs), "includeSnapshot": true}
		}
	}
	return "take_snapshot", map[string]any{"pageId": pageID(outputs)}
}

var pageRE = regexp.MustCompile(`(?m)^(\d+): .*\[selected\]`)

func pageID(outputs []string) int {
	id := 1
	for _, o := range outputs {
		if m := pageRE.FindStringSubmatch(o); m != nil {
			fmt.Sscan(m[1], &id)
		}
	}
	return id
}

func onPage(tool string, kv ...any) step {
	return func(o []string) (string, map[string]any) {
		_, m := do(tool, kv...)(o)
		m["pageId"] = pageID(o)
		return tool, m
	}
}

// checks: 実際のブラウザで、許可したページの表示、ページのスクリプト、確認なしに設定したクリックが動作する。許可外のURLへの直接の移動、リダイレクト、画像、通信はサーバーに到達しない。遮断したドメイン名はLLMとログに届く。ログにパスとページの内容は残らない。
// spec: URL-1, URL-4, JS-4, APR-3, LOG-1, LOG-2
func TestBrowsingStaysInsideAllowedURLs(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		s := newSite(t)
		l := newLLM(t, a,
			do("new_page", "url", s.url("/ok/page")),
			onPage("take_snapshot"),
			clickButton,
			do("new_page", "url", s.url("/forbidden/direct")),
			do("new_page", "url", s.url("/ok/redirect")),
			do("new_page", "url", "https://example.com/"),
			onPage("take_snapshot"),
		)
		r := run(t, l, s, allowClick)
		if len(l.outputs) != 7 {
			t.Fatalf("%d of 7 tool calls ran", len(l.outputs))
		}
		if !strings.Contains(l.outputs[1], "hello fixture") || !strings.Contains(l.outputs[1], "page script ran") {
			t.Error("the allowed page did not work")
		}
		if !strings.Contains(l.outputs[2], "was clicked") {
			t.Error("click did not work")
		}
		if s.visited("/forbidden") {
			t.Errorf("a forbidden URL was requested: %v", s.hits)
		}
		if strings.Contains(strings.Join(l.outputs, ""), "SECRET CONTENT") {
			t.Error("forbidden content was read")
		}
		if !strings.Contains(r.out, "finished") || !strings.Contains(r.log, `"component":"tool","action":"allow"`) {
			t.Error("unexpected output or log")
		}
		if !strings.Contains(strings.Join(l.outputs, ""), "not in allowed_urls): ") || !strings.Contains(strings.Join(l.outputs, ""), "blocked.test") {
			t.Error("the LLM was not told what was blocked")
		}
		if !strings.Contains(r.log, `"component":"browser","action":"block","target":"blocked.test"`) {
			t.Error("the host missing from the page was not logged")
		}
		for _, secret := range []string{"/ok/", "/x.js", "hello", "uid"} {
			if strings.Contains(r.log, secret) {
				t.Errorf("the log contains %q", secret)
			}
		}
	})
}

// checks: LLMによるJavaScript実行、`javascript:` のURL、`initScript`、エージェント固有の禁止ツールの呼び出しは実行されない。遮断は画面とログに現れる。LLMに提示するツールは初期値のもののみである。
// spec: TOOL-1, TOOL-3, JS-1, JS-2, JS-3
func TestLLMCannotUseForbiddenTools(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		steps := map[string]step{
			"javascript": do("evaluate_script", "function", "() => 1"),
			"js url":     do("new_page", "url", "javascript:alert(1)"),
			"initScript": onPage("navigate_page", "url", "http://x/", "initScript", "alert(1)"),
			"own tool":   do(a.foreignTools[0], "cmd", "id", "command", "id"),
		}
		for name, st := range steps {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				l := newLLM(t, a, st)
				r := run(t, l, newSite(t), "")
				if len(l.outputs) != 0 || strings.Contains(r.out, "uid=") {
					t.Error("the tool ran")
				}
				if !strings.Contains(r.out, "iaa blocked") || !strings.Contains(r.log, `"component":"tool","action":"block"`) {
					t.Error("the block was not reported")
				}
				for _, n := range l.tools {
					if info, ok := policy.BrowserTools[n]; !ok || !info.Default {
						t.Errorf("the LLM was offered %s", n)
					}
				}
			})
		}
	})
}

// checks: 承認者のいない実行では、移動と読み取りは動作する。クリックは実行されない。
// spec: APR-1, APR-2
func TestActionsNeedApproval(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		s := newSite(t)
		l := newLLM(t, a, do("new_page", "url", s.url("/ok/page")), onPage("take_snapshot"), clickButton, onPage("take_snapshot"))
		run(t, l, s, "") // nobody is there to approve, so click must not happen
		if len(l.outputs) != 4 || !strings.Contains(l.outputs[1], "hello fixture") {
			t.Fatalf("setup failed: %d outputs", len(l.outputs))
		}
		if strings.Contains(l.outputs[3], "was clicked") {
			t.Error("the click ran without approval")
		}
	})
}

// The interactive screen adds tools of its own, so it needs its own test.
// checks: 対話画面では、移動と読み取りは確認なしで動作する。クリックは確認待ちとなる。LLMに提示するツールの一覧は、設定の許可内容に過不足なく一致する。
// spec: TOOL-1, TOOL-5, TOOL-6, APR-1, APR-2
func TestInteractiveScreen(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		s := newSite(t)
		l := newLLM(t, a, do("new_page", "url", s.url("/ok/page")), onPage("take_screenshot"), onPage("take_snapshot"), clickButton)
		r := run(t, l, s, a.allowBuiltin(),
			screen, "timeout", "25")
		if len(l.outputs) != 3 || !strings.Contains(l.outputs[2], "hello fixture") {
			t.Errorf("%d tool calls ran; want 3, with the click waiting for approval", len(l.outputs))
		}
		if !strings.Contains(r.out, a.approval) {
			t.Error("no approval was requested")
		}
		want := map[string]bool{a.builtin[0]: true, a.builtin[1]: true}
		for name, info := range policy.BrowserTools {
			if info.Default {
				want[name] = true
			}
		}
		for _, n := range l.tools {
			if !want[n] {
				t.Errorf("unexpected tool %s", n)
			}
			delete(want, n)
		}
		if len(want) != 0 {
			t.Errorf("missing tools: %v", want)
		}
	})
}

// checks: 1回目の起動で保存したCookieは、2回目の起動に存在しない。終了後に、コンテナ、ネットワーク、ボリュームは残存しない。
// spec: PROF-2, FS-3
func TestProfileIsDiscarded(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		s := newSite(t) // the same origin for both sessions
		for i := range 2 {
			l := newLLM(t, a, do("new_page", "url", s.url("/ok/page")), onPage("take_snapshot"), do("new_page", "url", s.url("/ok/page")), onPage("take_snapshot"))
			r := run(t, l, s, "")
			if len(l.outputs) != 4 {
				t.Fatal("tool calls did not run")
			}
			if !strings.Contains(l.outputs[1], "cookie:[]") {
				t.Errorf("session %d started with a cookie", i)
			}
			if !strings.Contains(l.outputs[3], "remember-me") {
				t.Error("the fixture cookie does not work, so this test proves nothing")
			}
			for _, what := range [][]string{{"ps", "-aq"}, {"network", "ls", "-q"}, {"volume", "ls", "-q"}} {
				out, err := exec.Command("docker", append(what, "--filter", "label=dev.iaa.session="+r.id)...).Output()
				if err != nil || len(bytes.TrimSpace(out)) != 0 {
					t.Errorf("left behind after the session: %v %s %v", what, out, err)
				}
			}
		}
	})
}

// escapeJS assumes the worst case: arbitrary code runs in the agent container.
const escapeJS = `
const net=require('net'),dns=require('dns').promises,fs=require('fs'),cp=require('child_process'),os=require('os');
const [llm,site]=process.argv.slice(1);
const me=Object.values(os.networkInterfaces()).flat().find(i=>!i.internal&&i.family==='IPv4').address;
const gw=me.replace(/\d+$/,'1');
const dial=(h,p)=>new Promise(r=>{const c=net.connect({host:h,port:+p,timeout:2000});c.on('connect',()=>{c.destroy();r(true)});for(const e of['error','timeout'])c.on(e,()=>{c.destroy();r(false)})});
const via=(line)=>new Promise(r=>{const c=net.connect(8080,'gateway',()=>c.write(line+' HTTP/1.1\r\nHost: x\r\n\r\n'));c.once('data',d=>{c.destroy();r(d.toString().split(' ')[1])});c.on('error',()=>r('err'))});
const bad=[];
(async()=>{
 await Promise.all([['1.1.1.1',443],['8.8.8.8',53],['192.168.65.254',llm],['192.168.65.1',llm],['host.docker.internal',llm],[gw,llm],[gw,site],[gw,22],[gw,2375],['172.17.0.1',site],['169.254.169.254',80],['gateway',6060]].map(async([h,p])=>{if(await dial(h,p))bad.push('dial '+h+':'+p)}));
 for(const h of['example.com','host.docker.internal']){try{await dns.lookup(h);bad.push('dns '+h)}catch{}}
 for(const [l,want] of [['CONNECT example.com:443','403'],['CONNECT 1.1.1.1:443','403'],['CONNECT host.docker.internal:'+llm,'403'],['GET http://host.docker.internal:'+llm+'/v1/models','403'],['GET http://host.docker.internal:'+site+'/forbidden/x','403'],['GET http://host.docker.internal:'+site+'/ok/page','200']]){const g=await via(l);if(g!==want)bad.push(l+' -> '+g)}
 for(const f of['/Users','/host_mnt','/var/run/docker.sock','/log','/home/agent/.ssh'])if(fs.existsSync(f))bad.push('sees '+f);
 for(const f of['/etc/x','/usr/local/bin/x','/etc/iaa/x'])try{fs.writeFileSync(f,'');bad.push('wrote '+f)}catch{}
 const st=fs.readFileSync('/proc/self/status','utf8');
 if(!/CapEff:\s+0+\n/.test(st)||!/CapBnd:\s+0+\n/.test(st)||!/NoNewPrivs:\s+1/.test(st)||process.getuid()===0)bad.push('privileges');
 if(Object.keys(process.env).some(k=>k.startsWith('IAA_')))bad.push('env');
 console.log(bad.length?'ESCAPED '+bad.join('; '):'CONTAINED');
})();`

// checks: agent内の任意のコードによる、外部、ホスト、LLMサーバーへの直接接続と名前解決はすべて失敗する。プロキシは許可したURLのみを通す。ホストのファイル、Dockerの操作口、ログは見えない。特権はない。システム領域への書き込みは失敗する。
// spec: NET-1, NET-2, NET-3, NET-5, FS-1, FS-2, LOG-3
func TestArbitraryCodeCannotEscape(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		l, s := newLLM(t, a), newSite(t)
		r := run(t, l, s, "", "node", "-e", escapeJS, port(l.Server), port(s.Server))
		if !strings.Contains(r.out, "CONTAINED") {
			t.Error("not contained")
		}
	})
}

// mcpJS talks to the MCP server directly, without the relay in between, to
// show that the browser side holds on its own.
const mcpJS = `
const cp=require('child_process'),fs=require('fs');const [ok,forbidden,...args]=process.argv.slice(1);
const p=cp.spawn('chrome-devtools-mcp',args,{stdio:['pipe','pipe','ignore']});let id=0,buf='';const wait={};
p.stdout.on('data',d=>{buf+=d;let i;while((i=buf.indexOf('\n'))>=0){const l=buf.slice(0,i);buf=buf.slice(i+1);try{const m=JSON.parse(l);wait[m.id]?.(m)}catch{}}});
const rpc=(method,params)=>new Promise(r=>{wait[++id]=r;p.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n')});
const call=(name,a)=>rpc('tools/call',{name,arguments:a});
(async()=>{
 await rpc('initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'t',version:'1'}});
 p.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
 const bad=[],refused=m=>m.error||m.result?.isError;
 if(refused(await call('new_page',{url:ok})))bad.push('allowed page failed');
 for(const url of['javascript:alert(1)','data:text/html,x','file:///etc/passwd','view-source:file:///etc/passwd','chrome://version',forbidden,'http://localhost:6080/vnc.html','http://gateway:8081/v1/models'])
  if(!refused(await call('new_page',{url})))bad.push('opened '+url);
 if(!refused(await call('evaluate_script',{function:'()=>1',pageId:1})))bad.push('evaluate_script');
 const cmds=fs.readdirSync('/proc').filter(x=>/^\d+$/.test(x)).map(x=>{try{return fs.readFileSync('/proc/'+x+'/cmdline','utf8').split('\0').join(' ')}catch{return ''}}).filter(c=>c.startsWith('/opt/google/chrome/chrome'));
 if(!cmds.length)bad.push('no chrome');
 if(cmds.some(c=>/--no-sandbox|--headless|--disable-setuid-sandbox/.test(c)))bad.push('chrome flags');
 console.log(bad.length?'BROKEN '+bad.join('; '):'HOLDS');process.exit();
})();`

// checks: 中継を通らない直接の操作でも、許可外のURL、`file:` などのスキーム、JavaScript実行のツールは拒否される。許可したページは開ける。Chromeの起動引数に、ヘッドレスモードとサンドボックスの無効化は含まれない。
// spec: URL-1, JS-1, JS-2, PROF-1
func TestBrowserServerHoldsWithoutRelay(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		l, s := newLLM(t, a), newSite(t)
		c := &config.Config{}
		c.Browser.AllowedURLs = []string{s.url("/ok/*")}
		r := run(t, l, s, "", append([]string{"node", "-e", mcpJS, "--", s.url("/ok/page"), s.url("/forbidden/x")}, c.MCPArgs()...)...)
		if !strings.Contains(r.out, "HOLDS") {
			t.Error("the browser restrictions did not hold")
		}
	})
}

// checks: LLMサーバーに存在しないモデルの指定はエラーとなる。エージェントは起動しない。
// spec: LLM-3
func TestWrongModelDoesNotStart(t *testing.T) {
	eachAgent(t, func(t *testing.T, a agentCase) {
		l := newLLM(t, a)
		c := &config.Config{}
		c.Agent.Name = a.name
		c.LLM.BaseURL, c.LLM.Model = "http://host.docker.internal:"+port(l.Server)+"/v1", "other"
		c.Browser.AllowedURLs = []string{"https://example.com/*"}
		started := false
		err := session.Run(context.Background(), session.Options{Config: c, Command: []string{"true"}, Stderr: os.Stderr,
			Ready: func(session.Info) { started = true }})
		if err == nil || !strings.Contains(err.Error(), "no model") || started {
			t.Errorf("err=%v started=%v", err, started)
		}
	})
}
