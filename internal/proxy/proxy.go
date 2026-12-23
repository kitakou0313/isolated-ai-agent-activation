// Package proxy is the browser's only way out of the isolated network.
package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"iaa/internal/audit"
	"iaa/internal/policy"
)

// HostAlias is the name under which containers reach services on the Mac.
const HostAlias = "host.docker.internal"

type Proxy struct {
	patterns  []*policy.Pattern
	log       *audit.Log
	transport *http.Transport
	lookup    func(ctx context.Context, host string) ([]netip.Addr, error)
}

func New(p *policy.Policy, log *audit.Log) (*Proxy, error) {
	x := &Proxy{log: log, lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}}
	for _, s := range p.AllowedURLs {
		pt, err := policy.ParsePattern(s)
		if err != nil {
			return nil, err
		}
		x.patterns = append(x.patterns, pt)
	}
	x.transport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return x.dial(ctx, addr)
		},
		DisableCompression:    true,
		ResponseHeaderTimeout: 2 * time.Minute,
		IdleConnTimeout:       30 * time.Second,
	}
	return x, nil
}

var errPrivate = errors.New("resolves to a private address")

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// dial resolves the name itself and connects to the checked address, so an
// allowed domain cannot be pointed at the Mac or the local network via DNS.
func (x *Proxy) dial(ctx context.Context, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var ips []netip.Addr
	_, litErr := netip.ParseAddr(host)
	if litErr == nil {
		ips = []netip.Addr{netip.MustParseAddr(host)}
	} else if ips, err = x.lookup(ctx, host); err != nil {
		return nil, err
	}
	// The user named these explicitly, so a private address is intended.
	explicit := litErr == nil || host == HostAlias
	last := error(errPrivate)
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() ||
			(!explicit && (ip.IsPrivate() || cgnat.Contains(ip))) {
			continue
		}
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

func (x *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		x.connect(w, r)
		return
	}
	target := r.URL.Host
	if r.URL.Scheme != "http" || target == "" {
		x.deny(w, target, "not a proxy request")
		return
	}
	ok := false
	for _, p := range x.patterns {
		ok = ok || p.MatchURL(r.URL)
	}
	if !ok {
		x.deny(w, target, "not in allowed_urls")
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Host = r.URL.Host // never let the Host header differ from the checked URL
	upgrade := out.Header.Get("Upgrade")
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "Keep-Alive", "Te", "Trailer", "Upgrade"} {
		out.Header.Del(h)
	}
	if upgrade != "" { // Chrome tunnels WebSockets with CONNECT instead
		x.deny(w, target, "upgrade over a plain proxy request")
		return
	}
	res, err := x.transport.RoundTrip(out)
	if err != nil {
		x.fail(w, target, err)
		return
	}
	defer res.Body.Close()
	x.log.Allow("network", target)
	for k, v := range res.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(res.StatusCode)
	copyFlush(w, res.Body)
}

func (x *Proxy) connect(w http.ResponseWriter, r *http.Request) {
	host, portS, err := net.SplitHostPort(r.Host)
	port, perr := strconv.Atoi(portS)
	if err != nil || perr != nil {
		x.deny(w, r.Host, "malformed CONNECT")
		return
	}
	ok := false
	for _, p := range x.patterns {
		ok = ok || p.MatchHost(host, port)
	}
	if !ok {
		x.deny(w, r.Host, "not in allowed_urls")
		return
	}
	up, err := x.dial(r.Context(), r.Host)
	if err != nil {
		x.fail(w, r.Host, err)
		return
	}
	defer up.Close()
	down, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer down.Close()
	x.log.Allow("network", r.Host)
	io.WriteString(down, "HTTP/1.1 200 Connection established\r\n\r\n")
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, buf); closeWrite(up); done <- struct{}{} }()
	go func() { io.Copy(down, up); closeWrite(down); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		t.CloseWrite()
	}
}

func (x *Proxy) deny(w http.ResponseWriter, target, reason string) {
	x.log.Block("network", target, reason)
	http.Error(w, "iaa: blocked: "+reason, http.StatusForbidden)
}

func (x *Proxy) fail(w http.ResponseWriter, target string, err error) {
	if errors.Is(err, errPrivate) {
		x.deny(w, target, errPrivate.Error())
		return
	}
	http.Error(w, "iaa: could not connect", http.StatusBadGateway)
}

func copyFlush(w http.ResponseWriter, r io.Reader) {
	rc := http.NewResponseController(w)
	b := make([]byte, 32<<10)
	for {
		n, err := r.Read(b)
		if n > 0 {
			if _, werr := w.Write(b[:n]); werr != nil {
				return
			}
			rc.Flush()
		}
		if err != nil {
			return
		}
	}
}
