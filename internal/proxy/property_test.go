package proxy

import (
	"bytes"
	"context"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"pgregory.net/rapid"

	"iaa/internal/audit"
	"iaa/internal/policy"
)

// v4class classifies an IPv4 address by plain byte comparison.
func v4class(b [4]byte) (never, private bool) {
	never = b[0] == 0 || b[0] == 127 || (b[0] == 169 && b[1] == 254) || b[0] >= 224
	private = b[0] == 10 || (b[0] == 172 && b[1]/16 == 1) || (b[0] == 192 && b[1] == 168) || (b[0] == 100 && b[1]/64 == 1)
	return
}

func genV4(t *rapid.T) [4]byte {
	b := [4]byte{}
	for i := range b {
		b[i] = rapid.Byte().Draw(t, "b")
	}
	if rapid.Bool().Draw(t, "special") {
		p := rapid.SampledFrom([][2]byte{{0, 0}, {10, 1}, {127, 0}, {169, 254}, {169, 253}, {172, 15}, {172, 16}, {172, 31}, {172, 32}, {192, 168}, {192, 167}, {100, 63}, {100, 64}, {100, 127}, {100, 128}, {223, 255}, {224, 0}, {255, 255}}).Draw(t, "prefix")
		b[0], b[1] = p[0], p[1]
	}
	return b
}

// checks: 生成したIPv4アドレスのうち、ループバックなどへの接続は常に拒否する。プライベートアドレスへの接続は、明示した場合のみ許可する。IPv6形式に埋め込んだIPv4アドレスも検査の対象である。
// spec: NET-4
func TestPropPrivateAddressesAreRefused(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		b := genV4(t)
		never, private := v4class(b)
		explicit := rapid.Bool().Draw(t, "explicit")
		want := !never && (explicit || !private)
		v4 := netip.AddrFrom4(b)
		for _, ip := range []netip.Addr{v4, netip.AddrFrom16(v4.As16())} { // plain and ::ffff:a.b.c.d
			if got := mayDial(ip, explicit); got != want {
				t.Fatalf("mayDial(%s, %v) = %v", ip, explicit, got)
			}
		}
		// No IPv6 wrapper may smuggle an IPv4 address past the check.
		for _, prefix := range [][]byte{{}, {0, 0x64, 0xff, 0x9b}, {0, 0x64, 0xff, 0x9b, 0, 1}} {
			var w [16]byte
			copy(w[:], prefix)
			copy(w[12:], b[:])
			if mayDial(netip.AddrFrom16(w), explicit) {
				t.Fatalf("%s was accepted", netip.AddrFrom16(w))
			}
		}
		if mayDial(netip.AddrFrom16([16]byte{0x20, 0x02, b[0], b[1], b[2], b[3]}), explicit) {
			t.Fatal("6to4 was accepted")
		}
	})
}

// checks: 名前解決の結果がプライベートアドレスまたはLLMサーバーである接続は拒否する。別名によるLLMサーバーへの接続も拒否の対象である。それ以外の接続は、この検査では拒否しない。
// spec: NET-3, NET-4, NET-5
func TestPropDialOnlyReachesPermittedTargets(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		llmIP, siteIP := netip.AddrFrom4(genV4(t)), netip.AddrFrom4(genV4(t))
		if rapid.Bool().Draw(t, "same") {
			siteIP = llmIP
		}
		host := rapid.SampledFrom([]string{"site.test", "alias.test", HostAlias, "llm.test", "10.1.2.3"}).Draw(t, "host")
		port := rapid.SampledFrom([]string{"443", "1234", "80"}).Draw(t, "port")
		var log bytes.Buffer
		x, err := New(&policy.Policy{LLMBaseURL: "http://llm.test:1234/v1", AllowedURLs: []string{"https://site.test/*"}}, audit.New(&log))
		if err != nil {
			t.Fatal(err)
		}
		x.lookup = func(_ context.Context, h string) ([]netip.Addr, error) {
			if h == "llm.test" {
				return []netip.Addr{llmIP}, nil
			}
			return []netip.Addr{siteIP}, nil
		}
		// A cancelled context makes any real connection attempt fail at once
		// with a context error, which tells attempts and refusals apart.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err = x.dial(ctx, host+":"+port)

		ip := siteIP
		switch host {
		case "llm.test":
			ip = llmIP
		case "10.1.2.3":
			ip = netip.MustParseAddr(host)
		}
		never, private := v4class(ip.As4())
		explicit := host == HostAlias || host == "10.1.2.3"
		switch {
		case never || (private && !explicit):
			if err != errPrivate {
				t.Fatalf("%s -> %s: %v", host, ip, err)
			}
		case ip == llmIP && port == "1234":
			if err != errLLM {
				t.Fatalf("the LLM is reachable as %s:%s (%s): %v", host, port, ip, err)
			}
		case err == errPrivate || err == errLLM:
			t.Fatalf("%s:%s -> %s was refused: %v", host, port, ip, err)
		}
	})
}

// checks: 許可していないホスト、ポート、スキームへの要求には403を返す。名前解決は行わない。遮断はログに残る。
// spec: NET-3, LOG-1
func TestPropUnlistedTargetsAreDeniedAndLogged(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		var log bytes.Buffer
		x, _ := New(&policy.Policy{LLMBaseURL: "http://llm.test/v1", AllowedURLs: []string{"https://ok.test/*", "http://ok.test/a/*"}}, audit.New(&log))
		x.lookup = func(context.Context, string) ([]netip.Addr, error) {
			t.Fatal("a refused name was looked up")
			return nil, nil
		}
		host := rapid.SampledFrom([]string{"ok.test", "ok.test", "ok.test.evil", "xok.test", "sub.ok.test", "ok.test.", "10.0.0.1", "[::1]", "gateway", "agent", ""}).Draw(t, "host")
		port := rapid.SampledFrom([]string{"443", "80", "22", "0", "99999", "x", ""}).Draw(t, "port")
		if host == "ok.test" { // the right host, so the port has to be wrong
			port = rapid.SampledFrom([]string{"22", "0", "8443", "99999"}).Draw(t, "wrong port")
		}
		r := httptest.NewRequest("GET", "http://placeholder/", nil)
		if host == "ok.test" || rapid.Bool().Draw(t, "connect") {
			r.Method, r.Host = "CONNECT", host+":"+port
		} else {
			r.URL = &url.URL{Scheme: rapid.SampledFrom([]string{"http", "https", "ftp", ""}).Draw(t, "scheme"), Host: host, Path: "/a/b"}
		}
		w := httptest.NewRecorder()
		x.ServeHTTP(w, r)
		if w.Code != 403 || !bytes.Contains(log.Bytes(), []byte(`"action":"block"`)) {
			t.Fatalf("%s %s %s: %d, log %s", r.Method, r.Host, r.URL, w.Code, &log)
		}
	})
}
