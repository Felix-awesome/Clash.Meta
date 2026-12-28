package mitm

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/metacubex/mihomo/log"
)

// Handler receives the decrypted HTTP request for an intercepted connection
// and returns the response to send back to the client, or nil to fall through
// to normal proxying. It is the seam through which rewrite rules are applied.
type Handler interface {
	// ServeMITM returns a response to short-circuit the request, or nil when
	// the request should continue to the real upstream.
	ServeMITM(req *http.Request) *http.Response

	// OnResponse is called after an upstream response is received but before it
	// is written to the client, letting a handler rewrite response headers or
	// body. It returns the (possibly replaced) response to send.
	OnResponse(resp *http.Response) *http.Response
}

// Interceptor terminates TLS for a single CONNECT tunnel and re-originates the
// plaintext stream, applying rules via its Handler.
type Interceptor struct {
	CA      *CA
	Handler Handler
	// DialUpstream dials the real destination. Defaults to net.DialTimeout.
	DialUpstream func(network, addr string) (net.Conn, error)
}

// Hijack takes an established CONNECT tunnel (the raw client connection after
// a "200 Connection established" response has been sent) and the destination
// host:port, and runs the MITM interception. The caller should have already
// written the 200 status to the client.
func (in *Interceptor) Hijack(clientConn net.Conn, hostPort string) {
	// A rewrite must never take the whole tunnel down. A panic here would end
	// the process that carries every other connection, so the one connection
	// that tripped over it is dropped and the rest keep running.
	defer func() {
		if r := recover(); r != nil {
			log.Errorln("[MITM] %s interception failed: %v\n%s", hostPort, r, debug.Stack())
			_ = clientConn.Close()
		}
	}()

	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}

	cert, key, err := in.CA.leafFor(host)
	if err != nil {
		clientConn.Close()
		return
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{cert.Raw},
			PrivateKey:  key,
			Leaf:        cert,
		}},
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
	}

	tlsConn := tls.Server(clientConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		tlsConn.Close()
		return
	}

	in.serveHTTP(tlsConn, hostPort, "https")
}

// HijackHTTP intercepts a plain HTTP connection and runs the same rewrite
// pipeline without TLS termination.
func (in *Interceptor) HijackHTTP(clientConn net.Conn, hostPort string) {
	defer func() {
		if r := recover(); r != nil {
			log.Errorln("[MITM] %s plain HTTP interception failed: %v\n%s", hostPort, r, debug.Stack())
			_ = clientConn.Close()
		}
	}()
	in.serveHTTP(clientConn, hostPort, "http")
}

func (in *Interceptor) serveHTTP(conn net.Conn, hostPort, scheme string) {
	defer conn.Close()

	transport := &http.Transport{
		Dial: func(network, addr string) (net.Conn, error) {
			if in.DialUpstream != nil {
				return in.DialUpstream(network, addr)
			}
			return net.DialTimeout(network, addr, 15*time.Second)
		},
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	reader := bufio.NewReader(conn)
	for {
		start := time.Now()
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}

		// Reconstruct the absolute URL from the Host header, since an
		// origin-form request has no scheme or host in its RequestURI.
		if req.URL.Scheme == "" {
			req.URL.Scheme = scheme
		}
		if req.Host == "" {
			req.Host = hostPort
		}
		if req.URL.Host == "" {
			req.URL.Host = req.Host
		}
		req.RequestURI = ""
		method, url := req.Method, req.URL.String()
		req, hits := withHitLog(req)
		written := &countingWriter{writer: conn}

		if in.Handler != nil {
			if resp := in.Handler.ServeMITM(req); resp != nil {
				writeResponse(written, resp)
				reportHit(hits, start, method, url, resp, uploadOf(req), written.bytes)
				if resp.Close || !reqIsKeepAlive(req) {
					return
				}
				continue
			}
		}

		// Re-originate upstream. Deleting Accept-Encoding lets Go's Transport
		// request gzip automatically and transparently decompress the response
		// so response-body, jsonjq, and JS scripts see plaintext instead of
		// compressed binary bytes.
		upstreamReq := req.Clone(req.Context())
		upstreamReq.Header.Del("Accept-Encoding")
		resp, err := client.Do(upstreamReq)
		if err != nil {
			failure := errorResponse(http.StatusBadGateway)
			writeResponse(written, failure)
			reportHit(hits, start, method, url, failure, uploadOf(req), written.bytes)
			return
		}

		decompressResponse(resp)

		if in.Handler != nil {
			resp = in.Handler.OnResponse(resp)
		}

		writeResponse(written, resp)
		reportHit(hits, start, method, url, resp, uploadOf(req), written.bytes)
		if resp.Close || !reqIsKeepAlive(req) {
			return
		}
	}
}

// decompressResponse wraps a still-compressed upstream body (gzip, deflate, br)
// so response rewrites and scripts always inspect plain bytes.
func decompressResponse(resp *http.Response) {
	if resp == nil || resp.Body == nil || resp.Body == http.NoBody {
		return
	}
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if enc == "" || enc == "identity" {
		return
	}
	var decoded io.ReadCloser
	switch enc {
	case "gzip":
		gr, err := gzip.NewReader(resp.Body)
		if err != nil {
			return
		}
		decoded = &wrappedReadCloser{Reader: gr, closeFn: func() error {
			_ = gr.Close()
			return resp.Body.Close()
		}}
	case "deflate":
		fr := flate.NewReader(resp.Body)
		decoded = &wrappedReadCloser{Reader: fr, closeFn: func() error {
			_ = fr.Close()
			return resp.Body.Close()
		}}
	case "br":
		br := brotli.NewReader(resp.Body)
		decoded = &wrappedReadCloser{Reader: br, closeFn: resp.Body.Close}
	default:
		return
	}
	resp.Body = decoded
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	resp.Uncompressed = true
}

type wrappedReadCloser struct {
	io.Reader
	closeFn func() error
}

func (w *wrappedReadCloser) Close() error {
	if w.closeFn != nil {
		return w.closeFn()
	}
	return nil
}

// uploadOf is the size the client sent for one exchange. A request carrying no
// body has no length to report.
func uploadOf(req *http.Request) int64 {
	if req.ContentLength <= 0 {
		return 0
	}
	return req.ContentLength
}

// countingWriter tallies the bytes written to the client, so a logged exchange
// reports what it actually answered with rather than what a header claimed.
type countingWriter struct {
	writer io.Writer
	bytes  int64
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	w.bytes += int64(n)
	return n, err
}

func reqIsKeepAlive(req *http.Request) bool {
	return !strings.EqualFold(req.Header.Get("Connection"), "close")
}

func writeResponse(w io.Writer, resp *http.Response) {
	if resp == nil {
		return
	}
	_ = resp.Write(w)
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
}

func errorResponse(code int) *http.Response {
	return &http.Response{
		StatusCode: code,
		Status:     http.StatusText(code),
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{},
		Body:       http.NoBody,
	}
}

// Set is a concurrency-safe collection of compiled rules plus the CA that
// signs certificates for intercepted connections.
type Set struct {
	mu               sync.RWMutex
	rules            []*Rule
	byTarget         map[Target][]*Rule
	hostnames        []*regexp.Regexp
	excludeHostnames []*regexp.Regexp
}

// NewSet builds an empty rule set.
func NewSet() *Set {
	return &Set{byTarget: make(map[Target][]*Rule)}
}

// Replace atomically swaps in a freshly compiled rule list.
func (s *Set) Replace(rules []*Rule) {
	byTarget := make(map[Target][]*Rule)
	for _, r := range rules {
		if r.Action == ActionHeader {
			byTarget[r.Target] = append(byTarget[r.Target], r)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = rules
	s.byTarget = byTarget
}

// SetHostnames installs the interception allow-list of a "[mitm]" section.
// Patterns may use the "*" and "?" wildcards Quantumult X accepts; a leading
// "-" excludes matching hosts from interception.
func (s *Set) SetHostnames(patterns []string) {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	excluded := make([]*regexp.Regexp, 0)
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		if strings.HasPrefix(pattern, "-") {
			if re := wildcardPattern(pattern[1:]); re != nil {
				excluded = append(excluded, re)
			}
			continue
		}
		if re := wildcardPattern(pattern); re != nil {
			compiled = append(compiled, re)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hostnames = compiled
	s.excludeHostnames = excluded
}

// HeaderRules returns the name/value header rules for a side, or nil.
func (s *Set) HeaderRules(target Target) []*Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byTarget[target]
}

// ReferencesHost reports whether any rule in the set could match a request to
// the given host. The CONNECT stage uses this to decide whether a tunnel needs
// interception at all, so unrelated hosts keep their TLS untouched.
func (s *Set) ReferencesHost(host string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, pattern := range s.excludeHostnames {
		if pattern.MatchString(host) {
			return false
		}
	}

	for _, pattern := range s.hostnames {
		if pattern.MatchString(host) {
			return true
		}
	}

	if len(s.rules) == 0 {
		return false
	}
	// Rules are regular expressions over the full request URL. At CONNECT time
	// only the host is known, so the host part of each pattern is matched on
	// its own, with the full-URL match kept as a fallback for patterns written
	// as bare substrings.
	url := "https://" + host + "/"
	for _, r := range s.rules {
		if r.hostProbe != nil && r.hostProbe.MatchString(host) {
			return true
		}
		if r.Matches(url) || r.Matches(host) {
			return true
		}
		if r.hostProbe == nil && rawMentionsHost(r.Raw, host) {
			return true
		}
	}
	return false
}

// Match returns the first terminal rule whose pattern matches url, or nil.
func (s *Set) Match(url string) *Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.rules {
		if !r.IsTerminal() {
			continue
		}
		if r.Matches(url) {
			return r
		}
	}
	return nil
}

// wildcardPattern compiles a hostname pattern where "*" matches any run of
// characters and "?" matches exactly one, which is the syntax of a Quantumult
// X "[mitm]" hostname list.
func wildcardPattern(pattern string) *regexp.Regexp {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return nil
	}
	var b strings.Builder
	b.WriteString(`(?i)^`)
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(`.*`)
		case '?':
			b.WriteString(`.`)
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString(`$`)
	compiled, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return compiled
}
