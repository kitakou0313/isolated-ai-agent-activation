package guard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"iaa/internal/audit"
)

// Chrome refuses URLs outside allowed_urls by itself, so the proxy never sees
// them. To let the user find out what a page was missing, Chrome's network log
// is read from a pipe and the hosts it blocked are reported to the gateway.

// NetlogPipe is where Chrome writes its network log.
const NetlogPipe = "/tmp/iaa/netlog"

// Chrome reports a blocked URL as ERR_INTERNET_DISCONNECTED.
const errBlocked = -106

// Netlog runs in the agent container for the whole session.
func Netlog() error {
	// Opened for writing too, so that Chrome may come and go.
	f, err := os.OpenFile(NetlogPipe, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	last := map[string]time.Time{}
	return blockedHosts(f, func(host string) {
		if time.Since(last[host]) < time.Second {
			return
		}
		if len(last) > 1000 {
			clear(last)
		}
		last[host] = time.Now()
		if res, err := client.Post("http://gateway:8082/blocked", "text/plain", strings.NewReader(host)); err == nil {
			res.Body.Close()
		}
	})
}

func blockedHosts(r io.Reader, report func(string)) error {
	br := bufio.NewReaderSize(r, 1<<20)
	urls := map[int64]string{}
	for {
		line, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull { // the header, or something irrelevant
			for err == bufio.ErrBufferFull {
				_, err = br.ReadSlice('\n')
			}
			line = nil
		}
		if err != nil {
			return err
		}
		if !bytes.Contains(line, []byte(`"url"`)) && !bytes.Contains(line, []byte(`"net_error"`)) {
			continue
		}
		var e struct {
			Source struct {
				ID int64 `json:"id"`
			} `json:"source"`
			Params struct {
				URL      string `json:"url"`
				NetError int    `json:"net_error"`
			} `json:"params"`
		}
		if json.Unmarshal(bytes.TrimRight(line, ",\r\n"), &e) != nil {
			continue
		}
		if e.Params.URL != "" {
			if len(urls) > 10000 {
				clear(urls)
			}
			urls[e.Source.ID] = e.Params.URL
		}
		if e.Params.NetError != 0 {
			if u, err := url.Parse(urls[e.Source.ID]); err == nil && u.Host != "" && e.Params.NetError == errBlocked {
				report(u.Host)
			}
			delete(urls, e.Source.ID)
		}
	}
}

var reportedHost = regexp.MustCompile(`^[a-zA-Z0-9.\-\[\]:]{1,200}$`)

// blockedHandler records what Netlog reports. The sender is not trusted, so
// all it can do is name hosts, in "blocked" log lines and notes to the LLM.
func blockedHandler(log *audit.Log, note func(string)) http.Handler {
	left := make(chan struct{}, 10000)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 201))
		if r.Method != http.MethodPost || r.URL.Path != "/blocked" || !reportedHost.Match(b) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		select {
		case left <- struct{}{}:
			log.Block("browser", string(b), "not in allowed_urls")
			note(string(b))
		default:
		}
	})
}
