package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jrgil20/rift/internal/inspector"
)

func TestNewValidation(t *testing.T) {
	validTLS := &tls.Config{MinVersion: tls.VersionTLS13}

	cases := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name:    "missing server addr",
			cfg:     Config{LocalAddr: "127.0.0.1:3000", Mode: "tcp", TLSConfig: validTLS},
			wantErr: true,
		},
		{
			name:    "missing local addr",
			cfg:     Config{ServerAddr: "127.0.0.1:8443", Mode: "tcp", TLSConfig: validTLS},
			wantErr: true,
		},
		{
			name:    "unsupported mode",
			cfg:     Config{ServerAddr: "127.0.0.1:8443", LocalAddr: "127.0.0.1:3000", Mode: "udp", TLSConfig: validTLS},
			wantErr: true,
		},
		{
			name:    "http mode missing subdomain",
			cfg:     Config{ServerAddr: "127.0.0.1:8443", LocalAddr: "127.0.0.1:3000", Mode: "http", TLSConfig: validTLS},
			wantErr: true,
		},
		{
			name:    "tcp mode negative port",
			cfg:     Config{ServerAddr: "127.0.0.1:8443", LocalAddr: "127.0.0.1:3000", Mode: "tcp", RemotePort: -1, TLSConfig: validTLS},
			wantErr: true,
		},
		{
			name:    "tcp mode port out of range",
			cfg:     Config{ServerAddr: "127.0.0.1:8443", LocalAddr: "127.0.0.1:3000", Mode: "tcp", RemotePort: 65536, TLSConfig: validTLS},
			wantErr: true,
		},
		{
			name:    "missing tls config",
			cfg:     Config{ServerAddr: "127.0.0.1:8443", LocalAddr: "127.0.0.1:3000", Mode: "tcp"},
			wantErr: true,
		},
		{
			name: "valid tcp config",
			cfg: Config{
				ServerAddr: "127.0.0.1:8443",
				LocalAddr:  "127.0.0.1:3000",
				Mode:       "tcp",
				RemotePort: 0,
				TLSConfig:  validTLS,
			},
		},
		{
			name: "valid http config",
			cfg: Config{
				ServerAddr: "127.0.0.1:8443",
				LocalAddr:  "127.0.0.1:3000",
				Mode:       "http",
				Subdomain:  "api",
				TLSConfig:  validTLS,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.cfg.InitialBackoff != defaultInitialBackoff {
				t.Fatalf("expected default InitialBackoff %v, got %v", defaultInitialBackoff, c.cfg.InitialBackoff)
			}
			if c.cfg.MaxBackoff != defaultMaxBackoff {
				t.Fatalf("expected default MaxBackoff %v, got %v", defaultMaxBackoff, c.cfg.MaxBackoff)
			}
			if c.dialCtx == nil || c.logger == nil {
				t.Fatalf("expected dialCtx and logger defaults to be populated")
			}
		})
	}
}

func TestHTTPTapLargePayload200KB(t *testing.T) {
	const payloadSize = 200 * 1024
	payload := bytes.Repeat([]byte("A1B2C3D4"), payloadSize/8)
	wantHash := sha256.Sum256(payload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if string(body) != "ping-body" {
			http.Error(w, "unexpected request body", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Test-Header", "preserved")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	insp := inspector.New(16, 64)
	defer func() { _ = insp.Close() }()

	localAddr := strings.TrimPrefix(srv.URL, "http://")
	cli, err := New(Config{
		ServerAddr: "127.0.0.1:8443",
		LocalAddr:  localAddr,
		Mode:       "http",
		Subdomain:  "app",
		TLSConfig:  &tls.Config{MinVersion: tls.VersionTLS13},
		Inspector:  insp,
	})
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	peerConn, streamConn := net.Pipe()
	defer func() { _ = peerConn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = streamConn.Close() }()
		cli.handleHTTPTap(ctx, streamConn)
	}()

	req, err := http.NewRequest(http.MethodPost, "http://app.localhost/upload?v=1", strings.NewReader("ping-body"))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Close = true
	if err := req.Write(peerConn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(peerConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	gotBody, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	_ = peerConn.Close()
	wg.Wait()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Test-Header") != "preserved" {
		t.Fatalf("expected X-Test-Header preserved, got %q", resp.Header.Get("X-Test-Header"))
	}
	if len(gotBody) != payloadSize {
		t.Fatalf("expected %d bytes, got %d", payloadSize, len(gotBody))
	}
	gotHash := sha256.Sum256(gotBody)
	if gotHash != wantHash {
		t.Fatalf("SHA-256 mismatch: got %x, want %x", gotHash, wantHash)
	}

	if !insp.Flush(time.Second) {
		t.Fatalf("inspector flush timed out")
	}
	entries := insp.Entries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 inspector entry, got %d", len(entries))
	}
	entry := entries[0]
	if entry.Method != http.MethodPost || entry.Path != "/upload?v=1" {
		t.Fatalf("unexpected method/path: %s %s", entry.Method, entry.Path)
	}
	if entry.StatusCode != http.StatusOK {
		t.Fatalf("expected entry status 200, got %d", entry.StatusCode)
	}
	if len(entry.RespBody) != inspector.MaxBodyCapture {
		t.Fatalf("expected captured RespBody length %d, got %d", inspector.MaxBodyCapture, len(entry.RespBody))
	}
	if !entry.RespTruncated {
		t.Fatalf("expected RespTruncated == true")
	}
	if entry.BytesOut != payloadSize {
		t.Fatalf("expected BytesOut == %d, got %d", payloadSize, entry.BytesOut)
	}
	if string(entry.ReqBody) != "ping-body" || entry.ReqTruncated {
		t.Fatalf("unexpected ReqBody %q truncated=%v", string(entry.ReqBody), entry.ReqTruncated)
	}
	if entry.Bypassed {
		t.Fatalf("expected Bypassed == false for regular HTTP response")
	}
}

func TestHTTPTapSSEBypassStreamsImmediately(t *testing.T) {
	firstChunkSeen := make(chan struct{})
	sendSecond := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: first\n\n")
		flusher.Flush()

		select {
		case <-sendSecond:
		case <-r.Context().Done():
			return
		}

		_, _ = io.WriteString(w, "data: second\n\n")
		flusher.Flush()
	}))
	defer srv.Close()

	insp := inspector.New(16, 64)
	defer func() { _ = insp.Close() }()

	localAddr := strings.TrimPrefix(srv.URL, "http://")
	cli, err := New(Config{
		ServerAddr: "127.0.0.1:8443",
		LocalAddr:  localAddr,
		Mode:       "http",
		Subdomain:  "events",
		TLSConfig:  &tls.Config{MinVersion: tls.VersionTLS13},
		Inspector:  insp,
	})
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	peerConn, streamConn := net.Pipe()
	defer func() { _ = peerConn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = streamConn.Close() }()
		cli.handleHTTPTap(ctx, streamConn)
	}()

	req, err := http.NewRequest(http.MethodGet, "http://events.localhost/stream", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Close = true
	if err := req.Write(peerConn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(peerConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	bodyReader := bufio.NewReader(resp.Body)
	line1, err := bodyReader.ReadString('\n')
	if err != nil {
		t.Fatalf("read first SSE line: %v", err)
	}
	if line1 != "data: first\n" {
		t.Fatalf("unexpected first SSE line: %q", line1)
	}
	blank1, err := bodyReader.ReadString('\n')
	if err != nil || blank1 != "\n" {
		t.Fatalf("unexpected SSE separator: %q (%v)", blank1, err)
	}

	close(firstChunkSeen)
	select {
	case <-firstChunkSeen:
		close(sendSecond)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for first chunk")
	}

	rest, err := io.ReadAll(bodyReader)
	if err != nil {
		t.Fatalf("read remaining SSE stream: %v", err)
	}
	if string(rest) != "data: second\n\n" {
		t.Fatalf("unexpected second SSE chunk: %q", string(rest))
	}

	_ = peerConn.Close()
	wg.Wait()

	if !insp.Flush(time.Second) {
		t.Fatalf("inspector flush timed out")
	}
	entries := insp.Entries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 inspector entry, got %d", len(entries))
	}
	entry := entries[0]
	if !entry.Bypassed {
		t.Fatalf("expected Bypassed == true for SSE stream")
	}
	if len(entry.RespBody) != 0 {
		t.Fatalf("expected empty RespBody for bypassed SSE stream, got %d bytes", len(entry.RespBody))
	}
	if entry.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200, got %d", entry.StatusCode)
	}
}

func TestCalculateBackoffBounds(t *testing.T) {
	cases := []struct {
		name    string
		initial time.Duration
		max     time.Duration
	}{
		{name: "standard", initial: 50 * time.Millisecond, max: 2 * time.Second},
		{name: "equal bounds", initial: 100 * time.Millisecond, max: 100 * time.Millisecond},
		{name: "small window", initial: 10 * time.Millisecond, max: 35 * time.Millisecond},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for attempt := 0; attempt <= 25; attempt++ {
				for sample := 0; sample < 20; sample++ {
					got := calculateBackoff(attempt, tc.initial, tc.max)
					if got < tc.initial || got > tc.max {
						t.Fatalf("attempt=%d backoff=%v outside [%v, %v]", attempt, got, tc.initial, tc.max)
					}
				}
			}
		})
	}
}

func TestHTTPTapRedactsSensitiveHeadersByDefault(t *testing.T) {
	var (
		gotBackendAuth   string
		gotBackendCookie string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBackendAuth = r.Header.Get("Authorization")
		gotBackendCookie = r.Header.Get("Cookie")
		w.Header().Set("Set-Cookie", "sid=supersecret; HttpOnly")
		w.Header().Set("X-Public", "visible")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	insp := inspector.New(16, 64)
	defer func() { _ = insp.Close() }()

	localAddr := strings.TrimPrefix(srv.URL, "http://")
	cli, err := New(Config{
		ServerAddr: "127.0.0.1:8443",
		LocalAddr:  localAddr,
		Mode:       "http",
		Subdomain:  "auth",
		TLSConfig:  &tls.Config{MinVersion: tls.VersionTLS13},
		Inspector:  insp,
	})
	if err != nil {
		t.Fatalf("New client: %v", err)
	}

	peerConn, streamConn := net.Pipe()
	defer func() { _ = peerConn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = streamConn.Close() }()
		cli.handleHTTPTap(ctx, streamConn)
	}()

	req, err := http.NewRequest(http.MethodGet, "http://auth.localhost/me", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer real-jwt-token")
	req.Header.Set("Cookie", "session=real-cookie")
	req.Header.Set("X-Trace-Id", "trace-123")
	req.Close = true
	if err := req.Write(peerConn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(peerConn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	_ = peerConn.Close()
	wg.Wait()

	if gotBackendAuth != "Bearer real-jwt-token" {
		t.Fatalf("backend Authorization = %q, want real header", gotBackendAuth)
	}
	if gotBackendCookie != "session=real-cookie" {
		t.Fatalf("backend Cookie = %q, want real header", gotBackendCookie)
	}
	if resp.Header.Get("Set-Cookie") != "sid=supersecret; HttpOnly" {
		t.Fatalf("downstream Set-Cookie = %q, want real header", resp.Header.Get("Set-Cookie"))
	}

	if !insp.Flush(time.Second) {
		t.Fatalf("inspector flush timed out")
	}
	entries := insp.Entries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 inspector entry, got %d", len(entries))
	}
	entry := entries[0]
	if got := entry.ReqHeaders.Get("Authorization"); got != "[REDACTED]" {
		t.Fatalf("captured ReqHeaders Authorization = %q, want [REDACTED]", got)
	}
	if got := entry.ReqHeaders.Get("Cookie"); got != "[REDACTED]" {
		t.Fatalf("captured ReqHeaders Cookie = %q, want [REDACTED]", got)
	}
	if got := entry.ReqHeaders.Get("X-Trace-Id"); got != "trace-123" {
		t.Fatalf("captured ReqHeaders X-Trace-Id = %q, want trace-123", got)
	}
	if got := entry.RespHeaders.Get("Set-Cookie"); got != "[REDACTED]" {
		t.Fatalf("captured RespHeaders Set-Cookie = %q, want [REDACTED]", got)
	}
	if got := entry.RespHeaders.Get("X-Public"); got != "visible" {
		t.Fatalf("captured RespHeaders X-Public = %q, want visible", got)
	}
}
