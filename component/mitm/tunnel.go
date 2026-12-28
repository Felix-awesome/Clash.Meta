package mitm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/sniffer"
	"github.com/metacubex/mihomo/log"
)

const (
	// tlsRecordTypeHandshake is the content type of a TLS handshake record,
	// which is always the first byte of a ClientHello.
	tlsRecordTypeHandshake byte = 0x16
	// tlsRecordHeaderLen is the fixed size of a TLS record header.
	tlsRecordHeaderLen = 5
	// maxClientHello bounds how much of the stream is buffered while looking
	// for the SNI. A ClientHello that does not fit is left alone.
	maxClientHello = 16 << 10
	// peekTimeout bounds how long the SNI peek may block, so a client that
	// opens a connection and then stalls cannot hold the goroutine.
	peekTimeout = 3 * time.Second
	// upstreamDialTimeout bounds a single re-originated request.
	upstreamDialTimeout = 15 * time.Second
)

// defaultUpstreamDial dials the real destination for an intercepted request.
// It goes through mihomo's dialer instead of net.Dial: under TUN a plain dial
// would be captured by the tunnel itself and loop back into the proxy.
func defaultUpstreamDial(network, addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), upstreamDialTimeout)
	defer cancel()
	return dialer.DialContext(ctx, network, addr)
}

// SetUpstreamDialer replaces how an intercepted request reaches its origin,
// which lets the caller route re-originated traffic through a proxy instead of
// dialing directly. Passing nil restores the default dialer.
func SetUpstreamDialer(fn func(network, addr string) (net.Conn, error)) {
	global.mu.Lock()
	defer global.mu.Unlock()
	global.dial = fn
}

var peekReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, maxClientHello)
	},
}

// replayConn replays only the bytes consumed during sniffing and drops the
// slice as soon as it is drained, avoiding pinning a 16 KiB bufio.Reader on
// every non-MITM connection.
type replayConn struct {
	net.Conn
	buf []byte
}

func (c *replayConn) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		if len(c.buf) == 0 {
			c.buf = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *replayConn) Upstream() any {
	return c.Conn
}

func (c *replayConn) ReaderReplaceable() bool {
	return len(c.buf) == 0
}

func (c *replayConn) WriterReplaceable() bool {
	return true
}

func releasePeekReader(conn net.Conn, reader *bufio.Reader) net.Conn {
	n := reader.Buffered()
	var saved []byte
	if n > 0 {
		peeked, _ := reader.Peek(n)
		saved = append([]byte(nil), peeked...)
	}
	reader.Reset(nil)
	peekReaderPool.Put(reader)
	if len(saved) == 0 {
		return conn
	}
	return &replayConn{Conn: conn, buf: saved}
}

// InterceptTunnel sniffs the TLS ClientHello or plain HTTP request at the head
// of an opaque connection (a TUN or redirect inbound), and when the target host
// is referenced by a rewrite rule, takes over the connection to decrypt/rewrite it.
func InterceptTunnel(conn net.Conn, hostPort string) (next net.Conn, handled bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Errorln("[MITM] %s handshake sniff failed: %v\n%s", hostPort, r, debug.Stack())
			_ = conn.Close()
			next, handled = nil, true
		}
	}()

	ca, set, engine, loader, dial, ok := snapshot()
	if !ok {
		return conn, false
	}

	reader := peekReaderPool.Get().(*bufio.Reader)
	reader.Reset(conn)

	if host, isTLS := sniffSNI(conn, reader); isTLS {
		wrapped := releasePeekReader(conn, reader)
		if !set.ReferencesHost(host) {
			return wrapped, false
		}
		port := "443"
		if _, p, err := net.SplitHostPort(hostPort); err == nil && p != "" {
			port = p
		}
		newInterceptor(ca, set, engine, loader, dial).Hijack(wrapped, net.JoinHostPort(host, port))
		return nil, true
	}

	if host, isHTTP := sniffHTTPHost(conn, reader); isHTTP {
		wrapped := releasePeekReader(conn, reader)
		if !set.ReferencesHost(host) {
			return wrapped, false
		}
		port := "80"
		if _, p, err := net.SplitHostPort(hostPort); err == nil && p != "" {
			port = p
		}
		target := host
		if _, _, err := net.SplitHostPort(host); err != nil {
			target = net.JoinHostPort(host, port)
		}
		newInterceptor(ca, set, engine, loader, dial).HijackHTTP(wrapped, target)
		return nil, true
	}

	return releasePeekReader(conn, reader), false
}

// sniffHTTPHost checks whether the buffered stream begins with an HTTP/1.x
// request and extracts the Host header without consuming the bytes.
func sniffHTTPHost(conn net.Conn, reader *bufio.Reader) (string, bool) {
	if reader.Buffered() == 0 {
		return "", false
	}
	peeked, _ := reader.Peek(reader.Buffered())
	if !looksLikeHTTPMethod(peeked) {
		return "", false
	}
	if err := conn.SetReadDeadline(time.Now().Add(peekTimeout)); err == nil {
		defer conn.SetReadDeadline(time.Time{})
	}
	// Read up to 4 KiB looking for the Host header line.
	const maxHTTPPeek = 4096
	for size := len(peeked); size <= maxHTTPPeek; {
		if host, found := extractHTTPHost(peeked); found {
			return host, true
		}
		if bytes.Contains(peeked, []byte("\r\n\r\n")) || size == maxHTTPPeek {
			return "", false
		}
		nextSize := size + 512
		if nextSize > maxHTTPPeek {
			nextSize = maxHTTPPeek
		}
		more, err := reader.Peek(nextSize)
		if len(more) <= len(peeked) || err != nil {
			if host, found := extractHTTPHost(more); found {
				return host, true
			}
			return "", false
		}
		peeked = more
		size = len(peeked)
	}
	return "", false
}

func looksLikeHTTPMethod(b []byte) bool {
	for _, prefix := range [][]byte{
		[]byte("GET "), []byte("POST "), []byte("PUT "),
		[]byte("DELETE "), []byte("HEAD "), []byte("OPTIONS "), []byte("PATCH "),
	} {
		if len(b) >= len(prefix) && bytes.Equal(b[:len(prefix)], prefix) {
			return true
		}
		if len(b) < len(prefix) && bytes.HasPrefix(prefix, b) {
			return true
		}
	}
	return false
}

func extractHTTPHost(data []byte) (string, bool) {
	idx := bytes.Index(data, []byte("\r\n"))
	if idx < 0 {
		return "", false
	}
	rest := data[idx+2:]
	for len(rest) > 0 {
		end := bytes.Index(rest, []byte("\r\n"))
		if end < 0 {
			return "", false
		}
		if end == 0 {
			return "", false
		}
		line := string(rest[:end])
		rest = rest[end+2:]
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			host := strings.TrimSpace(line[5:])
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if host != "" {
				return host, true
			}
			return "", false
		}
	}
	return "", false
}

// sniffSNI walks the handshake records at the head of the stream until the
// ClientHello is complete and returns the server name it advertises.
func sniffSNI(conn net.Conn, reader *bufio.Reader) (string, bool) {
	// Bound the peek first: a silent peer would otherwise block the goroutine
	// forever waiting for a ClientHello that never arrives.
	if err := conn.SetReadDeadline(time.Now().Add(peekTimeout)); err == nil {
		defer conn.SetReadDeadline(time.Time{})
	}

	// The first byte decides cheaply: anything but a handshake record is not
	// TLS, and the connection is left untouched.
	first, err := reader.Peek(1)
	if err != nil || first[0] != tlsRecordTypeHandshake {
		return "", false
	}

	offset := 0
	for offset+tlsRecordHeaderLen <= maxClientHello {
		// A short peek means the peer closed or stalled; the length check
		// below is what decides, so the error itself is not needed.
		header, _ := reader.Peek(offset + tlsRecordHeaderLen)
		if len(header) < offset+tlsRecordHeaderLen {
			return "", false
		}
		if header[offset] != tlsRecordTypeHandshake ||
			!validTLSVersion(header[offset+1], header[offset+2]) {
			return "", false
		}
		recordLen := int(binary.BigEndian.Uint16(header[offset+3 : offset+tlsRecordHeaderLen]))
		if recordLen == 0 || offset+tlsRecordHeaderLen+recordLen > maxClientHello {
			return "", false
		}
		total := offset + tlsRecordHeaderLen + recordLen
		buf, _ := reader.Peek(total)
		if len(buf) < total {
			return "", false
		}
		if host, sniffErr := sniffer.SniffTLS(buf); sniffErr == nil {
			if host != nil && *host != "" {
				return *host, true
			}
			return "", false
		}
		// A ClientHello larger than one record continues in the next one.
		offset = total
	}
	return "", false
}

// validTLSVersion reports whether the record version is a TLS handshake
// version a ClientHello can carry: SSL 3.0 through TLS 1.2 on the wire, with
// TLS 1.3 still announcing 1.2 (0x0303) for compatibility.
func validTLSVersion(major, minor byte) bool {
	return major == 3 && minor <= 4
}
