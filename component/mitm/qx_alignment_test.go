package mitm

import (
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

func TestHostProbeParenthesizedPath(t *testing.T) {
	rule, err := ParseRule(`^https?://(sdk|wb)app\.uve\.weibo\.com(/interface/sdk/sdkad.php|/wbapplua/wbpullad.lua) url reject-200`)
	if err != nil {
		t.Fatalf("ParseRule: %v", err)
	}
	set := NewSet()
	set.Replace([]*Rule{rule})
	for _, host := range []string{"sdkapp.uve.weibo.com", "wbapp.uve.weibo.com"} {
		if !set.ReferencesHost(host) {
			t.Errorf("expected ReferencesHost(%q) to be true", host)
		}
	}
	if set.ReferencesHost("other.weibo.com") {
		t.Errorf("expected ReferencesHost(other.weibo.com) to be false")
	}
}

func TestHostnameExclusionsAndAppendPrefix(t *testing.T) {
	parsed, errs := Parse("[mitm]\nhostname = %APPEND% *.example.com, -skip.example.com\n")
	if len(errs) != 0 {
		t.Fatalf("Parse errors: %v", errs)
	}
	set := NewSet()
	set.SetHostnames(parsed.Hostnames)
	if !set.ReferencesHost("api.example.com") {
		t.Error("expected api.example.com to be intercepted")
	}
	if set.ReferencesHost("skip.example.com") {
		t.Error("expected -skip.example.com to be excluded")
	}
}

func TestRedirectCaptureGroupExpansion(t *testing.T) {
	rule, err := ParseRule(`^https?://(www\.)?google\.cn/(.*) url 302 https://www.google.com/$2`)
	if err != nil {
		t.Fatalf("ParseRule: %v", err)
	}
	set := NewSet()
	set.Replace([]*Rule{rule})
	req, _ := http.NewRequest(http.MethodGet, "https://www.google.cn/search?q=test", nil)
	resp := set.RewriteRequest(req, nil)
	if resp == nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 response, got %v", resp)
	}
	if got := resp.Header.Get("Location"); got != "https://www.google.com/search?q=test" {
		t.Fatalf("Location = %q, want https://www.google.com/search?q=test", got)
	}
}

func TestHeaderRewriteUnescapesCRLF(t *testing.T) {
	rule, err := ParseRule(`^https://example\.com/ url request-header (\r\n)Host: example\.com(\r\n) request-header $1Host: example.com\r\nX-Injected: yes$2`)
	if err != nil {
		t.Fatalf("ParseRule: %v", err)
	}
	set := NewSet()
	set.Replace([]*Rule{rule})
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/api", nil)
	req.Host = "example.com"
	set.RewriteRequest(req, nil)
	if got := req.Header.Get("X-Injected"); got != "yes" {
		t.Fatalf("X-Injected = %q, want yes", got)
	}
}

func TestPCRELookaheadFallback(t *testing.T) {
	rule, err := ParseRule(`^https://api\.example\.com/(?!health).* url reject-200`)
	if err != nil {
		t.Fatalf("ParseRule with lookahead failed: %v", err)
	}
	if !rule.Matches("https://api.example.com/ads") {
		t.Error("expected lookahead rule to match /ads")
	}
	if rule.Matches("https://api.example.com/health") {
		t.Error("expected lookahead rule not to match /health")
	}
}

func TestDecompressGzipAndBrotliResponses(t *testing.T) {
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte(`{"ad":true}`))
	_ = gw.Close()

	var brBuf bytes.Buffer
	bw := brotli.NewWriter(&brBuf)
	_, _ = bw.Write([]byte(`{"ad":true}`))
	_ = bw.Close()

	for _, tc := range []struct {
		enc  string
		body []byte
	}{
		{"gzip", gzBuf.Bytes()},
		{"br", brBuf.Bytes()},
	} {
		resp := &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Encoding": {tc.enc}},
			Body:       io.NopCloser(bytes.NewReader(tc.body)),
		}
		decompressResponse(resp)
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("%s read: %v", tc.enc, err)
		}
		if string(got) != `{"ad":true}` {
			t.Fatalf("%s decoded = %q, want {\"ad\":true}", tc.enc, string(got))
		}
		if resp.Header.Get("Content-Encoding") != "" {
			t.Fatalf("%s Content-Encoding header not cleared", tc.enc)
		}
	}
}

func TestPlainHTTPInterceptTunnel(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vip":false}`))
	}))
	defer upstream.Close()

	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	rule, err := ParseRule(`^http://plain\.example\.com/info url response-body "vip":false response-body "vip":true`)
	if err != nil {
		t.Fatalf("ParseRule: %v", err)
	}
	set := NewSet()
	set.Replace([]*Rule{rule})

	Enable(true, ca, set)
	SetUpstreamDialer(func(network, addr string) (net.Conn, error) {
		return net.Dial("tcp", upstream.Listener.Addr().String())
	})
	defer func() {
		Enable(false, ca, NewSet())
		SetUpstreamDialer(nil)
	}()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	done := make(chan bool, 1)
	go func() {
		_, handled := InterceptTunnel(serverConn, "1.2.3.4:80")
		done <- handled
	}()

	_, _ = clientConn.Write([]byte("GET /info HTTP/1.1\r\nHost: plain.example.com\r\nConnection: close\r\n\r\n"))
	raw, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if !<-done {
		t.Fatal("expected InterceptTunnel to handle plain HTTP")
	}
	if !strings.Contains(string(raw), `"vip":true`) {
		t.Fatalf("expected rewritten body, got:\n%s", string(raw))
	}
}

func TestLeafCertCacheBoundedAndKeyReused(t *testing.T) {
	ca, err := NewCA()
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	_, key1, err := ca.leafFor("a.example.com")
	if err != nil {
		t.Fatalf("leafFor a: %v", err)
	}
	_, key2, err := ca.leafFor("b.example.com")
	if err != nil {
		t.Fatalf("leafFor b: %v", err)
	}
	if key1 != key2 {
		t.Error("expected leaf certs to reuse shared ECDSA key")
	}
	for i := 0; i < maxLeafCertCache+10; i++ {
		if _, _, err := ca.leafFor("h" + string(rune('a'+i%26)) + string(rune('0'+i/26)) + ".example.com"); err != nil {
			t.Fatalf("leafFor %d: %v", i, err)
		}
	}
	if len(ca.certCache) > maxLeafCertCache {
		t.Fatalf("certCache len = %d, exceeds cap %d", len(ca.certCache), maxLeafCertCache)
	}
}
