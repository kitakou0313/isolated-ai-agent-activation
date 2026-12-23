package policy

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Pattern is the subset of the URLPattern syntax accepted in allowed_urls. The
// subset is small so that Chrome and the proxy cannot disagree about it:
// a fixed scheme, a host that is exact or starts with "*.", an optional fixed
// port, and a path in which only "*" is special.
type Pattern struct {
	Raw      string
	Scheme   string
	Host     string // without the leading "*."
	Wildcard bool
	Port     int
	path     *regexp.Regexp
}

// Browsers rewrite other characters before comparing, so a pattern with them
// would mean something else to Chrome than to the proxy.
var pathRE = regexp.MustCompile("^[a-zA-Z0-9/*._~%!$&',;=@-]+$")

var numberRE = regexp.MustCompile(`^([0-9]+|0x[0-9a-f]*)$`)

var hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// ParsePattern parses one allowed_urls entry.
func ParsePattern(s string) (*Pattern, error) {
	bad := func(why string) (*Pattern, error) {
		return nil, fmt.Errorf("allowed_urls: %q: %s", s, why)
	}
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok || (scheme != "http" && scheme != "https") {
		return bad("must start with http:// or https://")
	}
	host, path, ok := strings.Cut(rest, "/")
	if !ok {
		return bad(`needs a path, for example "/*"`)
	}
	path = "/" + path
	if !pathRE.MatchString(path) {
		return bad(`the path may only contain letters, digits and / * - . _ ~ % ! $ & ' , ; = @ (percent-encode others)`)
	}
	// URLPattern resolves these even when a "*" follows, as in "/..*".
	for _, seg := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '*' }) {
		if s := strings.ReplaceAll(strings.ToLower(seg), "%2e", "."); s == "." || s == ".." {
			return bad(`the path may not contain "." or ".." segments, not even next to *`)
		}
	}
	p := &Pattern{Raw: s, Scheme: scheme, Port: 443}
	if scheme == "http" {
		p.Port = 80
	}
	if h, port, ok := strings.Cut(host, ":"); ok {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return bad("the port must be a number")
		}
		host, p.Port = h, n
	}
	if h, ok := strings.CutPrefix(host, "*."); ok {
		host, p.Wildcard = h, true
	}
	if strings.Contains(host, "*") {
		return bad(`in the host, "*" is only allowed as a leading "*."`)
	}
	if !hostRE.MatchString(host) || strings.Contains(host, "..") {
		return bad("the host must be a lowercase ASCII name (use punycode for others)")
	}
	// Browsers read any host ending in a number as an IPv4 address: 127.1 and
	// 0x7f.1 are both 127.0.0.1. Accept only the ordinary notation.
	if last := host[strings.LastIndex(host, ".")+1:]; numberRE.MatchString(last) && net.ParseIP(host) == nil {
		return bad("write IP addresses in full, as in 192.168.0.1")
	}
	if p.Wildcard && (!strings.Contains(host, ".") || net.ParseIP(host) != nil) {
		return bad("the wildcard is too broad")
	}
	if ip := net.ParseIP(host); host == "localhost" || strings.HasSuffix(host, ".localhost") || (ip != nil && ip.IsLoopback()) {
		return bad("localhost would be the container itself; use host.docker.internal for services on this Mac")
	}
	p.Host = host
	p.path = regexp.MustCompile("^" + strings.ReplaceAll(regexp.QuoteMeta(path), `\*`, ".*") + "$")
	return p, nil
}

// MatchHost reports whether a connection to host:port is within the pattern.
func (p *Pattern) MatchHost(host string, port int) bool {
	host = strings.ToLower(host)
	if port != p.Port {
		return false
	}
	if p.Wildcard {
		return strings.HasSuffix(host, "."+p.Host)
	}
	return host == p.Host
}

// MatchURL reports whether a full URL is within the pattern.
func (p *Pattern) MatchURL(u *url.URL) bool {
	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if s := u.Port(); s != "" {
		port, _ = strconv.Atoi(s)
	}
	path := u.RawPath // as received; EscapedPath may re-encode it
	if path == "" {
		path = u.EscapedPath()
	}
	if path == "" {
		path = "/"
	}
	return u.Scheme == p.Scheme && p.MatchHost(u.Hostname(), port) && p.path.MatchString(path)
}
