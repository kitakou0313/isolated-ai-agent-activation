package proxy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"iaa/internal/audit"
	"iaa/internal/policy"
)

func start(t *testing.T, dns map[string]string, urls ...string) (string, *bytes.Buffer) {
	var log bytes.Buffer
	x, err := New(&policy.Policy{AllowedURLs: urls}, audit.New(&log))
	if err != nil {
		t.Fatal(err)
	}
	x.lookup = func(_ context.Context, h string) ([]netip.Addr, error) {
		if ip, ok := dns[h]; ok {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}
		return nil, fmt.Errorf("no such host")
	}
	s := httptest.NewServer(x)
	t.Cleanup(s.Close)
	return s.Listener.Addr().String(), &log
}

func raw(t *testing.T, addr, req string) int {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, req)
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode
}

// checks: 許可外のホストとポート、許可外のパスへのHTTP要求、プライベートアドレスに解決される許可ドメインへの要求には、403を返す。15件の遮断はすべてログに残る。ログにURLのパスは含まれない。
// spec: NET-3, NET-4, LOG-1, LOG-2
func TestDenied(t *testing.T) {
	dns := map[string]string{
		"rebind.test": "192.168.1.1", "loop.test": "127.0.0.1", "meta.test": "169.254.169.254",
		"mapped.test": "::ffff:10.0.0.1", "ula.test": "fd00::1", "evil.test": "203.0.113.1",
	}
	addr, log := start(t, dns, "https://rebind.test/*", "https://loop.test/*", "https://meta.test/*",
		"https://mapped.test/*", "https://ula.test/*", "http://site.test/ok/*")
	for _, target := range []string{
		"evil.test:443", "rebind.test:443", "loop.test:443", "meta.test:443", "mapped.test:443", "ula.test:443",
		"rebind.test:22", "1.1.1.1:443", "gateway:8081", "host.docker.internal:1234",
	} {
		if got := raw(t, addr, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); got != 403 {
			t.Errorf("CONNECT %s = %d", target, got)
		}
	}
	for _, u := range []string{"http://evil.test/", "http://site.test/private", "http://site.test:8080/ok/a", "https://rebind.test/"} {
		if got := raw(t, addr, "GET "+u+" HTTP/1.1\r\nHost: site.test\r\n\r\n"); got != 403 {
			t.Errorf("GET %s = %d", u, got)
		}
	}
	if got := raw(t, addr, "GET /ok/a HTTP/1.1\r\nHost: site.test\r\n\r\n"); got != 403 {
		t.Errorf("origin-form request = %d", got)
	}
	if n := strings.Count(log.String(), `"action":"block"`); n != 15 {
		t.Errorf("%d blocks logged:\n%s", n, log)
	}
	if strings.Contains(log.String(), "private\"") {
		t.Error("the log contains a path")
	}
}
