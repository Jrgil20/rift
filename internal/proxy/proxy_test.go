package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type noCloseWriteConn struct {
	net.Conn
}

func TestBridgeBidirectionalAndHalfClose(t *testing.T) {
	t.Parallel()

	frontendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen frontend: %v", err)
	}
	defer frontendLn.Close()

	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()

	// Backend server waits for full EOF (half-close) from client before
	// writing its final response, verifying CloseWrite propagation.
	serverErrCh := make(chan error, 1)
	go func() {
		srvConn, acceptErr := backendLn.Accept()
		if acceptErr != nil {
			serverErrCh <- acceptErr
			return
		}
		defer srvConn.Close()

		got, readErr := io.ReadAll(srvConn)
		if readErr != nil {
			serverErrCh <- readErr
			return
		}
		if string(got) != "hello-half-close" {
			serverErrCh <- fmt.Errorf("unexpected payload %q", string(got))
			return
		}
		if _, writeErr := io.WriteString(srvConn, "trailing-response-bytes"); writeErr != nil {
			serverErrCh <- writeErr
			return
		}
		serverErrCh <- nil
	}()

	clientConn, err := net.Dial("tcp", frontendLn.Addr().String())
	if err != nil {
		t.Fatalf("dial frontend: %v", err)
	}
	defer clientConn.Close()

	a, err := frontendLn.Accept()
	if err != nil {
		t.Fatalf("accept frontend: %v", err)
	}
	defer a.Close()

	b, err := net.Dial("tcp", backendLn.Addr().String())
	if err != nil {
		t.Fatalf("dial backend: %v", err)
	}
	defer b.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	bridgeErrCh := make(chan error, 1)
	go func() {
		bridgeErrCh <- Bridge(ctx, a, b)
	}()

	if _, err := io.WriteString(clientConn, "hello-half-close"); err != nil {
		t.Fatalf("client write: %v", err)
	}
	tcpClient, ok := clientConn.(*net.TCPConn)
	if !ok {
		t.Fatal("expected *net.TCPConn")
	}
	if err := tcpClient.CloseWrite(); err != nil {
		t.Fatalf("client CloseWrite: %v", err)
	}

	resp, err := io.ReadAll(clientConn)
	if err != nil {
		t.Fatalf("client ReadAll: %v", err)
	}
	if string(resp) != "trailing-response-bytes" {
		t.Fatalf("got response %q, want %q", string(resp), "trailing-response-bytes")
	}

	if err := <-serverErrCh; err != nil {
		t.Fatalf("backend server error: %v", err)
	}
	if err := <-bridgeErrCh; err != nil {
		t.Fatalf("Bridge returned error: %v", err)
	}
}

func TestBridgeWithoutCloseWrite(t *testing.T) {
	t.Parallel()

	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	defer c1.Close()
	defer s1.Close()
	defer c2.Close()
	defer s2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	bridgeErrCh := make(chan error, 1)
	go func() {
		bridgeErrCh <- Bridge(ctx, noCloseWriteConn{Conn: s1}, noCloseWriteConn{Conn: c2})
	}()

	doneWrite := make(chan error, 1)
	go func() {
		_, err := io.WriteString(c1, "ping")
		if err == nil {
			err = c1.Close()
		}
		doneWrite <- err
	}()

	buf := make([]byte, 4)
	if _, err := io.ReadFull(s2, buf); err != nil {
		t.Fatalf("read s2: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("got %q, want ping", string(buf))
	}
	if _, err := io.WriteString(s2, "pong"); err != nil {
		t.Fatalf("write s2: %v", err)
	}
	_ = s2.Close()

	if err := <-doneWrite; err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := <-bridgeErrCh; err != nil {
		t.Fatalf("Bridge error: %v", err)
	}
}

func TestBridgeContextCancellation(t *testing.T) {
	t.Parallel()

	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 1: %v", err)
	}
	defer ln1.Close()

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 2: %v", err)
	}
	defer ln2.Close()

	peer1, err := net.Dial("tcp", ln1.Addr().String())
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	defer peer1.Close()

	a, err := ln1.Accept()
	if err != nil {
		t.Fatalf("accept 1: %v", err)
	}
	defer a.Close()

	peer2, err := net.Dial("tcp", ln2.Addr().String())
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	defer peer2.Close()

	b, err := ln2.Accept()
	if err != nil {
		t.Fatalf("accept 2: %v", err)
	}
	defer b.Close()

	ctx, cancel := context.WithCancel(context.Background())
	bridgeErrCh := make(chan error, 1)
	go func() {
		bridgeErrCh <- Bridge(ctx, a, b)
	}()

	// Write a byte to ensure both copy goroutines are active before canceling.
	if _, err := io.WriteString(peer1, "x"); err != nil {
		t.Fatalf("write peer1: %v", err)
	}
	one := make([]byte, 1)
	if _, err := io.ReadFull(peer2, one); err != nil {
		t.Fatalf("read peer2: %v", err)
	}

	cancel()

	select {
	case err := <-bridgeErrCh:
		if err != nil {
			t.Fatalf("Bridge returned unexpected error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Bridge did not unblock after context cancellation")
	}
}

func TestBridgeNilConns(t *testing.T) {
	t.Parallel()

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	if err := Bridge(context.Background(), nil, c1); err == nil {
		t.Fatal("expected error for nil first conn")
	}
	if err := Bridge(context.Background(), c1, nil); err == nil {
		t.Fatal("expected error for nil second conn")
	}
}

func TestExtractSubdomain(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		host       string
		baseDomain string
		wantSub    string
		wantOK     bool
	}{
		{name: "with port", host: "api.localhost:8080", baseDomain: "", wantSub: "api", wantOK: true},
		{name: "without port", host: "app1.localhost", baseDomain: "", wantSub: "app1", wantOK: true},
		{name: "uppercase", host: "API.LOCALHOST", baseDomain: "", wantSub: "api", wantOK: true},
		{name: "uppercase with port", host: "API.LOCALHOST:8080", baseDomain: "localhost", wantSub: "api", wantOK: true},
		{name: "bare base domain", host: "localhost", baseDomain: "", wantSub: "", wantOK: false},
		{name: "bare base domain with port", host: "localhost:8080", baseDomain: "", wantSub: "", wantOK: false},
		{name: "multi-level subdomain", host: "foo.bar.localhost", baseDomain: "", wantSub: "foo.bar", wantOK: true},
		{name: "trailing dots", host: "foo.bar.localhost.", baseDomain: "localhost.", wantSub: "foo.bar", wantOK: true},
		{name: "ipv4", host: "127.0.0.1:8080", baseDomain: "", wantSub: "", wantOK: false},
		{name: "ipv6", host: "[::1]:8080", baseDomain: "", wantSub: "", wantOK: false},
		{name: "empty host", host: "", baseDomain: "", wantSub: "", wantOK: false},
		{name: "empty subdomain label", host: ".localhost", baseDomain: "", wantSub: "", wantOK: false},
		{name: "double dot label", host: "foo..bar.localhost", baseDomain: "", wantSub: "", wantOK: false},
		{name: "leading dot label", host: ".foo.localhost", baseDomain: "", wantSub: "", wantOK: false},
		{name: "whitespace in subdomain", host: "foo bar.localhost", baseDomain: "", wantSub: "", wantOK: false},
		{name: "slash in subdomain", host: "foo/bar.localhost", baseDomain: "", wantSub: "", wantOK: false},
		{name: "suffix without dot", host: "notlocalhost", baseDomain: "", wantSub: "", wantOK: false},
		{name: "custom base domain", host: "svc.rift.example.com:443", baseDomain: "rift.example.com", wantSub: "svc", wantOK: true},
		{name: "bare custom base domain", host: "rift.example.com", baseDomain: "rift.example.com", wantSub: "", wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := ExtractSubdomain(tc.host, tc.baseDomain)
			if ok != tc.wantOK || got != tc.wantSub {
				t.Fatalf("ExtractSubdomain(%q, %q) = (%q, %v), want (%q, %v)",
					tc.host, tc.baseDomain, got, ok, tc.wantSub, tc.wantOK)
			}
		})
	}
}

func TestNewL7ReverseProxy(t *testing.T) {
	t.Parallel()

	firstEventReceived := make(chan struct{})

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Backend-Reply", "ok")
			if r.Method == http.MethodPut {
				w.WriteHeader(http.StatusCreated)
			} else {
				w.WriteHeader(http.StatusAccepted)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"method":            r.Method,
				"host":              r.Host,
				"path":              r.URL.Path,
				"raw_query":         r.URL.RawQuery,
				"custom":            r.Header.Get("X-Custom-Header"),
				"x_forwarded_for":   r.Header.Get("X-Forwarded-For"),
				"x_forwarded_proto": r.Header.Get("X-Forwarded-Proto"),
				"body":              string(body),
			})
		case "/sse":
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "streaming unsupported", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)

			_, _ = io.WriteString(w, "data: event-1\n\n")
			flusher.Flush()

			// Block second event until client confirms receipt of first event,
			// proving FlushInterval: -1 flushes immediately without buffering.
			select {
			case <-firstEventReceived:
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, "data: event-2\n\n")
			flusher.Flush()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	backendAddr := backend.Listener.Addr().String()
	rp, transport := NewL7ReverseProxy(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", backendAddr)
	}, nil)
	defer transport.CloseIdleConnections()

	frontend := httptest.NewServer(rp)
	defer frontend.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	for _, tc := range []struct {
		method     string
		body       string
		wantStatus int
	}{
		{method: http.MethodGet, body: "", wantStatus: http.StatusAccepted},
		{method: http.MethodPost, body: "post-payload", wantStatus: http.StatusAccepted},
		{method: http.MethodPut, body: "put-payload", wantStatus: http.StatusCreated},
	} {
		req, err := http.NewRequest(tc.method, frontend.URL+"/echo?foo=bar&n=1", bytes.NewBufferString(tc.body))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Host = "api.localhost:8080"
		req.Header.Set("X-Custom-Header", "rift-test")

		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s request failed: %v", tc.method, err)
		}
		func() {
			defer resp.Body.Close()

			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("%s status = %d, want %d", tc.method, resp.StatusCode, tc.wantStatus)
			}
			if got := resp.Header.Get("X-Backend-Reply"); got != "ok" {
				t.Fatalf("X-Backend-Reply = %q, want ok", got)
			}

			var payload map[string]string
			if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if payload["method"] != tc.method {
				t.Fatalf("method = %q, want %q", payload["method"], tc.method)
			}
			if payload["host"] != "api.localhost:8080" {
				t.Fatalf("host = %q, want api.localhost:8080", payload["host"])
			}
			if payload["raw_query"] != "foo=bar&n=1" {
				t.Fatalf("raw_query = %q, want foo=bar&n=1", payload["raw_query"])
			}
			if payload["custom"] != "rift-test" {
				t.Fatalf("custom header = %q, want rift-test", payload["custom"])
			}
			if payload["x_forwarded_for"] == "" {
				t.Fatal("expected non-empty X-Forwarded-For")
			}
			if payload["x_forwarded_proto"] != "http" {
				t.Fatalf("x_forwarded_proto = %q, want http", payload["x_forwarded_proto"])
			}
			if payload["body"] != tc.body {
				t.Fatalf("body = %q, want %q", payload["body"], tc.body)
			}
		}()
	}

	// Verify SSE streaming flushes immediately.
	sseReq, err := http.NewRequest(http.MethodGet, frontend.URL+"/sse", nil)
	if err != nil {
		t.Fatalf("new SSE request: %v", err)
	}
	sseResp, err := client.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	defer sseResp.Body.Close()

	if ct := sseResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("SSE Content-Type = %q", ct)
	}

	reader := bufio.NewReader(sseResp.Body)
	line1, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read first SSE line: %v", err)
	}
	if line1 != "data: event-1\n" {
		t.Fatalf("first SSE line = %q, want %q", line1, "data: event-1\n")
	}
	// Consume blank line separating SSE events, then release second event.
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read separator line: %v", err)
	}
	close(firstEventReceived)

	line2, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read second SSE line: %v", err)
	}
	if line2 != "data: event-2\n" {
		t.Fatalf("second SSE line = %q, want %q", line2, "data: event-2\n")
	}
}

func TestNewL7ReverseProxyErrorHandlers(t *testing.T) {
	t.Parallel()

	rpDefault, transportDefault := NewL7ReverseProxy(func(ctx context.Context) (net.Conn, error) {
		return nil, errors.New("stream dial failed")
	}, nil)
	defer transportDefault.CloseIdleConnections()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://api.localhost/fail", nil)
	rpDefault.ServeHTTP(rec, req)

	resp := rec.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var errBody struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&errBody); err != nil {
		t.Fatalf("decode error JSON: %v", err)
	}
	if errBody.Error != "bad_gateway" || errBody.Message != "upstream tunnel unavailable" {
		t.Fatalf("unexpected error JSON: %+v", errBody)
	}
	if strings.Contains(errBody.Message, "stream dial failed") {
		t.Fatalf("internal error leaked in bad gateway message: %q", errBody.Message)
	}

	var called bool
	rpCustom, transportCustom := NewL7ReverseProxy(func(ctx context.Context) (net.Conn, error) {
		return nil, errors.New("custom dial failure")
	}, func(w http.ResponseWriter, r *http.Request, err error) {
		called = true
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	defer transportCustom.CloseIdleConnections()

	rec2 := httptest.NewRecorder()
	rpCustom.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://api.localhost/", nil))
	resp2 := rec2.Result()
	defer resp2.Body.Close()

	if !called || resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("custom error handler not invoked properly: called=%v status=%d", called, resp2.StatusCode)
	}
}

func TestL7ReverseProxyStripsUntrustedXFF(t *testing.T) {
	t.Parallel()

	gotXFF := make(chan string, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXFF <- strings.Join(r.Header.Values("X-Forwarded-For"), ", ")
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	backendAddr := backend.Listener.Addr().String()
	rp, transport := NewL7ReverseProxy(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", backendAddr)
	}, nil)
	defer transport.CloseIdleConnections()

	req := httptest.NewRequest(http.MethodGet, "http://api.localhost/", nil)
	req.RemoteAddr = "203.0.113.5:54321"
	req.Header.Set("X-Forwarded-For", "127.0.0.1")

	rec := httptest.NewRecorder()
	rp.ServeHTTP(rec, req)
	resp := rec.Result()
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	xff := <-gotXFF
	if xff != "203.0.113.5" {
		t.Fatalf("X-Forwarded-For = %q, want %q (untrusted header must be stripped)", xff, "203.0.113.5")
	}
}

func TestIsValidSubdomain(t *testing.T) {
	t.Parallel()

	label63 := strings.Repeat("a", 63)
	label64 := strings.Repeat("a", 64)
	valid253 := strings.Join([]string{
		strings.Repeat("a", 63),
		strings.Repeat("b", 63),
		strings.Repeat("c", 63),
		strings.Repeat("d", 61),
	}, ".") // 63+1+63+1+63+1+61 = 253
	invalid254 := valid253 + "e"

	tests := []struct {
		name string
		sub  string
		want bool
	}{
		{name: "simple", sub: "api", want: true},
		{name: "alphanumeric and hyphen", sub: "core-api-2", want: true},
		{name: "multi-label", sub: "v1.core-api", want: true},
		{name: "63 byte label", sub: label63, want: true},
		{name: "253 byte total", sub: valid253, want: true},
		{name: "empty", sub: "", want: false},
		{name: "escape control char", sub: "api\x1bevil", want: false},
		{name: "nul control char", sub: "api\x00", want: false},
		{name: "at sign", sub: "user@evil", want: false},
		{name: "wildcard star", sub: "*", want: false},
		{name: "label > 63 bytes", sub: label64, want: false},
		{name: "total > 253 bytes", sub: invalid254, want: false},
		{name: "leading hyphen", sub: "-api", want: false},
		{name: "trailing hyphen", sub: "api-", want: false},
		{name: "label leading hyphen", sub: "v1.-api", want: false},
		{name: "label trailing hyphen", sub: "v1.api-", want: false},
		{name: "empty label", sub: "a..b", want: false},
		{name: "uppercase rejected", sub: "API", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := IsValidSubdomain(tc.sub); got != tc.want {
				t.Fatalf("IsValidSubdomain(%q) = %v, want %v", tc.sub, got, tc.want)
			}
		})
	}
}
