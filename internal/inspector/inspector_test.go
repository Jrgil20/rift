package inspector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBoundedBuffer200KBMultiWriter(t *testing.T) {
	const totalSize = 200 * 1024
	payload := make([]byte, totalSize)
	for i := range payload {
		payload[i] = byte((i*31 + 7) % 251)
	}
	wantSum := sha256.Sum256(payload)

	var downstream bytes.Buffer
	buf := NewBoundedBuffer(0) // defaults to MaxBodyCapture (65536)
	mw := io.MultiWriter(&downstream, buf)

	// Write in varied chunks to exercise partial fills and post-limit discards.
	for off := 0; off < len(payload); {
		step := 4099
		if off+step > len(payload) {
			step = len(payload) - off
		}
		n, err := mw.Write(payload[off : off+step])
		if err != nil {
			t.Fatalf("MultiWriter.Write failed at offset %d: %v", off, err)
		}
		if n != step {
			t.Fatalf("MultiWriter.Write wrote %d bytes, want %d", n, step)
		}
		off += step
	}

	gotSum := sha256.Sum256(downstream.Bytes())
	if gotSum != wantSum {
		t.Fatalf("downstream SHA-256 mismatch: got %x, want %x", gotSum, wantSum)
	}

	if buf.Written() != totalSize {
		t.Fatalf("Written() = %d, want %d", buf.Written(), totalSize)
	}
	if !buf.Truncated() {
		t.Fatal("Truncated() = false, want true")
	}

	captured := buf.Bytes()
	if len(captured) != MaxBodyCapture {
		t.Fatalf("len(Bytes()) = %d, want %d", len(captured), MaxBodyCapture)
	}
	if !bytes.Equal(captured, payload[:MaxBodyCapture]) {
		t.Fatal("captured prefix does not match first 64 KB of payload")
	}
}

func TestBoundedBufferExactLimitNotTruncated(t *testing.T) {
	buf := NewBoundedBuffer(MaxBodyCapture)
	exact := bytes.Repeat([]byte("a"), MaxBodyCapture)

	n, err := buf.Write(exact)
	if err != nil || n != MaxBodyCapture {
		t.Fatalf("Write returned (%d, %v), want (%d, nil)", n, err, MaxBodyCapture)
	}
	if buf.Truncated() {
		t.Fatal("Truncated() = true on exact limit, want false")
	}
	if buf.Written() != MaxBodyCapture {
		t.Fatalf("Written() = %d, want %d", buf.Written(), MaxBodyCapture)
	}

	// Zero-byte write at exact limit must not flip Truncated.
	if _, err := buf.Write(nil); err != nil {
		t.Fatalf("zero write failed: %v", err)
	}
	if buf.Truncated() {
		t.Fatal("Truncated() flipped to true on empty write")
	}

	// Writing 1 more byte triggers truncation.
	if _, err := buf.Write([]byte("x")); err != nil {
		t.Fatalf("overflow write failed: %v", err)
	}
	if !buf.Truncated() {
		t.Fatal("Truncated() = false after overflow, want true")
	}
	if buf.Written() != MaxBodyCapture+1 {
		t.Fatalf("Written() = %d, want %d", buf.Written(), MaxBodyCapture+1)
	}
}

func TestShouldBypass(t *testing.T) {
	tests := []struct {
		name        string
		reqHeaders  http.Header
		respHeaders http.Header
		want        bool
	}{
		{
			name:        "websocket upgrade lowercase",
			reqHeaders:  http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}},
			respHeaders: http.Header{},
			want:        true,
		},
		{
			name:        "websocket upgrade mixed case with connection list",
			reqHeaders:  http.Header{"Upgrade": {"WebSocket"}, "Connection": {"keep-alive, upgrade"}},
			respHeaders: nil,
			want:        true,
		},
		{
			name:        "websocket upgrade in request without connection upgrade",
			reqHeaders:  http.Header{"Upgrade": {"WebSocket"}},
			respHeaders: nil,
			want:        false,
		},
		{
			name:        "websocket upgrade in request with non-upgrade connection",
			reqHeaders:  http.Header{"Upgrade": {"websocket"}, "Connection": {"keep-alive"}},
			respHeaders: nil,
			want:        false,
		},
		{
			name:        "websocket upgrade in response headers",
			reqHeaders:  nil,
			respHeaders: http.Header{"Upgrade": {"websocket"}},
			want:        true,
		},
		{
			name:        "sse content-type only in request headers",
			reqHeaders:  http.Header{"Content-Type": {"text/event-stream"}},
			respHeaders: http.Header{"Content-Type": {"application/json"}},
			want:        false,
		},
		{
			name:        "sse response with charset",
			reqHeaders:  http.Header{"Accept": {"text/event-stream"}},
			respHeaders: http.Header{"Content-Type": {"text/event-stream; charset=utf-8"}},
			want:        true,
		},
		{
			name:        "sse uppercase content-type",
			reqHeaders:  nil,
			respHeaders: http.Header{"Content-Type": {"TEXT/EVENT-STREAM"}},
			want:        true,
		},
		{
			name:        "json request and response",
			reqHeaders:  http.Header{"Content-Type": {"application/json"}},
			respHeaders: http.Header{"Content-Type": {"application/json; charset=utf-8"}},
			want:        false,
		},
		{
			name:        "nil headers",
			reqHeaders:  nil,
			respHeaders: nil,
			want:        false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShouldBypass(tc.reqHeaders, tc.respHeaders); got != tc.want {
				t.Fatalf("ShouldBypass() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReplayAgainstHTTPTestServer(t *testing.T) {
	var (
		gotMethod string
		gotPath   string
		gotCustom string
		gotConn   string
		gotBody   []byte
	)
	respPayload := `{"status":"replayed"}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.RequestURI()
		gotCustom = r.Header.Get("X-Custom-Token")
		gotConn = r.Header.Get("X-Hop-Secret")
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("server failed reading body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, respPayload)
	}))
	defer srv.Close()

	insp := New(0, 0)
	defer func() {
		if err := insp.Close(); err != nil {
			t.Fatalf("Close() error: %v", err)
		}
	}()

	reqBody := []byte(`{"hello":"world"}`)
	captured := Entry{
		Method: http.MethodPost,
		Path:   "/v1/webhooks?retry=1",
		ReqHeaders: http.Header{
			"Content-Type":   {"application/json"},
			"X-Custom-Token": {"secret-123"},
			"Connection":     {"Keep-Alive, X-Hop-Secret"},
			"Keep-Alive":     {"timeout=5"},
			"X-Hop-Secret":   {"should-be-stripped"},
			"Content-Length": {"999"},
		},
		ReqBody: reqBody,
	}

	localAddr := strings.TrimPrefix(srv.URL, "http://")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	replayed, err := Replay(ctx, localAddr, captured, insp)
	if err != nil {
		t.Fatalf("Replay() returned error: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Fatalf("server got method %q, want POST", gotMethod)
	}
	if gotPath != "/v1/webhooks?retry=1" {
		t.Fatalf("server got path %q, want /v1/webhooks?retry=1", gotPath)
	}
	if gotCustom != "secret-123" {
		t.Fatalf("server got X-Custom-Token %q, want secret-123", gotCustom)
	}
	if gotConn != "" {
		t.Fatalf("hop-by-hop header X-Hop-Secret leaked: %q", gotConn)
	}
	if !bytes.Equal(gotBody, reqBody) {
		t.Fatalf("server got body %q, want %q", gotBody, reqBody)
	}

	if !replayed.Replayed {
		t.Fatal("replayed.Replayed = false, want true")
	}
	if replayed.StatusCode != http.StatusCreated {
		t.Fatalf("replayed.StatusCode = %d, want %d", replayed.StatusCode, http.StatusCreated)
	}
	if replayed.BytesIn != int64(len(reqBody)) {
		t.Fatalf("replayed.BytesIn = %d, want %d", replayed.BytesIn, len(reqBody))
	}
	if replayed.BytesOut != int64(len(respPayload)) {
		t.Fatalf("replayed.BytesOut = %d, want %d", replayed.BytesOut, len(respPayload))
	}
	if string(replayed.RespBody) != respPayload {
		t.Fatalf("replayed.RespBody = %q, want %q", replayed.RespBody, respPayload)
	}
	if replayed.RespTruncated {
		t.Fatal("replayed.RespTruncated = true, want false")
	}

	if !insp.Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}
	entries := insp.Entries()
	if len(entries) != 1 {
		t.Fatalf("len(Entries()) = %d, want 1", len(entries))
	}
	if !entries[0].Replayed {
		t.Fatal("stored entry Replayed = false, want true")
	}
	if entries[0].StatusCode != http.StatusCreated {
		t.Fatalf("stored entry StatusCode = %d, want %d", entries[0].StatusCode, http.StatusCreated)
	}
}

func TestReplayLargeResponseTruncated(t *testing.T) {
	const respSize = 150 * 1024
	bigResp := bytes.Repeat([]byte("R"), respSize)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bigResp)
	}))
	defer srv.Close()

	replayed, err := Replay(context.Background(), srv.URL, Entry{Method: http.MethodGet, Path: "large"}, nil)
	if err != nil {
		t.Fatalf("Replay() error: %v", err)
	}
	if !replayed.RespTruncated {
		t.Fatal("RespTruncated = false, want true")
	}
	if len(replayed.RespBody) != MaxBodyCapture {
		t.Fatalf("len(RespBody) = %d, want %d", len(replayed.RespBody), MaxBodyCapture)
	}
	if replayed.BytesOut != respSize {
		t.Fatalf("BytesOut = %d, want %d", replayed.BytesOut, respSize)
	}
	if replayed.Path != "/large" {
		t.Fatalf("Path = %q, want /large", replayed.Path)
	}
}

func TestSaturationNonBlockingAndDrops(t *testing.T) {
	t.Run("paused_from_start", func(t *testing.T) {
		insp := NewPaused(DefaultRingCapacity, DefaultEventBuffer)
		defer func() {
			if err := insp.Close(); err != nil {
				t.Fatalf("Close() error: %v", err)
			}
		}()

		const totalEmits = 2000
		done := make(chan struct{})
		go func() {
			defer close(done)
			for n := 0; n < totalEmits; n++ {
				insp.Emit(Entry{Method: http.MethodGet, Path: "/sat"})
			}
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Emit blocked when consumer was paused")
		}

		wantDrops := uint64(totalEmits - DefaultEventBuffer)
		if got := insp.DroppedEvents(); got != wantDrops {
			t.Fatalf("DroppedEvents() = %d, want %d", got, wantDrops)
		}

		insp.ResumeConsumer()
		if !insp.Flush(2 * time.Second) {
			t.Fatal("Flush after ResumeConsumer timed out")
		}
		stats := insp.Stats()
		if stats.TotalCaptured != DefaultEventBuffer {
			t.Fatalf("TotalCaptured = %d, want %d", stats.TotalCaptured, DefaultEventBuffer)
		}
	})

	t.Run("pause_and_resume_running", func(t *testing.T) {
		insp := New(DefaultRingCapacity, 64)
		defer func() {
			if err := insp.Close(); err != nil {
				t.Fatalf("Close() error: %v", err)
			}
		}()

		insp.PauseConsumer()
		for n := 0; n < 200; n++ {
			insp.Emit(Entry{Method: http.MethodPost, Path: "/pause"})
		}
		if got := insp.DroppedEvents(); got != 200-64 {
			t.Fatalf("DroppedEvents() = %d, want %d", got, 200-64)
		}

		insp.ResumeConsumer()
		if !insp.Flush(2 * time.Second) {
			t.Fatal("Flush after ResumeConsumer timed out")
		}
		if got := len(insp.Entries()); got != 64 {
			t.Fatalf("len(Entries()) = %d, want 64", got)
		}
	})
}

func TestRingBufferWrapAndPercentiles(t *testing.T) {
	insp := New(DefaultRingCapacity, 2048)
	defer func() {
		if err := insp.Close(); err != nil {
			t.Fatalf("Close() error: %v", err)
		}
	}()

	var (
		subMu    sync.Mutex
		subCount int
	)
	insp.Subscribe(func(e Entry) {
		subMu.Lock()
		subCount++
		subMu.Unlock()
	})

	const total = 600
	for n := 1; n <= total; n++ {
		ok := insp.Emit(Entry{
			Method:   http.MethodGet,
			Path:     "/items",
			Duration: time.Duration(n) * time.Millisecond,
		})
		if !ok {
			t.Fatalf("Emit %d unexpectedly dropped", n)
		}
	}

	if !insp.Flush(2 * time.Second) {
		t.Fatal("Flush timed out")
	}

	entries := insp.Entries()
	if len(entries) != DefaultRingCapacity {
		t.Fatalf("len(Entries()) = %d, want %d", len(entries), DefaultRingCapacity)
	}

	// Stored entries should be IDs 101..600 with durations 101ms..600ms.
	if entries[0].ID != 101 || entries[0].Duration != 101*time.Millisecond {
		t.Fatalf("oldest entry = (%d, %v), want (101, 101ms)", entries[0].ID, entries[0].Duration)
	}
	if entries[len(entries)-1].ID != 600 || entries[len(entries)-1].Duration != 600*time.Millisecond {
		t.Fatalf("newest entry = (%d, %v), want (600, 600ms)", entries[len(entries)-1].ID, entries[len(entries)-1].Duration)
	}

	if _, ok := insp.Get(100); ok {
		t.Fatal("Get(100) = true after ring wrap, want false")
	}
	got101, ok := insp.Get(101)
	if !ok || got101.Duration != 101*time.Millisecond {
		t.Fatalf("Get(101) = (%+v, %v), want duration 101ms", got101, ok)
	}

	stats := insp.Stats()
	if stats.TotalCaptured != total {
		t.Fatalf("TotalCaptured = %d, want %d", stats.TotalCaptured, total)
	}
	if stats.DroppedEvents != 0 {
		t.Fatalf("DroppedEvents = %d, want 0", stats.DroppedEvents)
	}
	// For 500 values [101ms..600ms]: p50 = 250th element = 350ms, p95 = 475th element = 575ms.
	if stats.P50 != 350*time.Millisecond {
		t.Fatalf("Stats.P50 = %v, want 350ms", stats.P50)
	}
	if stats.P95 != 575*time.Millisecond {
		t.Fatalf("Stats.P95 = %v, want 575ms", stats.P95)
	}

	subMu.Lock()
	if subCount != total {
		subMu.Unlock()
		t.Fatalf("subscriber observed %d events, want %d", subCount, total)
	}
	subMu.Unlock()

	insp.Clear()
	if got := insp.Entries(); len(got) != 0 {
		t.Fatalf("Entries after Clear = %d, want 0", len(got))
	}
	clearedStats := insp.Stats()
	if clearedStats.P50 != 0 || clearedStats.P95 != 0 {
		t.Fatalf("Stats percentiles after Clear = (%v, %v), want (0, 0)", clearedStats.P50, clearedStats.P95)
	}

	// Close must be idempotent.
	if err := insp.Close(); err != nil {
		t.Fatalf("first Close() error: %v", err)
	}
	if err := insp.Close(); err != nil {
		t.Fatalf("second Close() error: %v", err)
	}
}

func TestRedactHeaders(t *testing.T) {
	if got := RedactHeaders(nil); got != nil {
		t.Fatalf("RedactHeaders(nil) = %v, want nil", got)
	}

	orig := http.Header{
		"Authorization":       {"Bearer secret-token"},
		"Proxy-Authorization": {"Basic dXNlcjpwYXNz"},
		"Cookie":              {"session=abc; csrf=xyz"},
		"Set-Cookie":          {"session=abc; HttpOnly", "prefs=dark"},
		"Content-Type":        {"application/json"},
		"X-Request-Id":        {"req-42"},
	}

	redacted := RedactHeaders(orig)

	for _, key := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie"} {
		vals := redacted[key]
		if len(vals) != 1 || vals[0] != "[REDACTED]" {
			t.Fatalf("redacted[%q] = %v, want [REDACTED]", key, vals)
		}
	}

	if got := redacted.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", got)
	}
	if got := redacted.Get("X-Request-Id"); got != "req-42" {
		t.Fatalf("X-Request-Id = %q, want req-42", got)
	}

	// Ensure original header map was not mutated.
	if orig.Get("Authorization") != "Bearer secret-token" {
		t.Fatalf("original Authorization was mutated: %q", orig.Get("Authorization"))
	}
	if orig.Get("Cookie") != "session=abc; csrf=xyz" {
		t.Fatalf("original Cookie was mutated: %q", orig.Get("Cookie"))
	}
}

func TestCapHeaders(t *testing.T) {
	if got := CapHeaders(nil, MaxHeaderCapture); got != nil {
		t.Fatalf("CapHeaders(nil) = %v, want nil", got)
	}
	if got := CapHeaders(http.Header{"X-Test": {"1"}}, 0); len(got) != 0 {
		t.Fatalf("CapHeaders(..., 0) = %v, want empty", got)
	}

	massive := http.Header{
		"X-Alpha": {"short"},
	}
	for i := 0; i < 200; i++ {
		key := http.CanonicalHeaderKey("X-Huge-" + strings.Repeat("A", 10) + string(rune('0'+i%10)))
		massive.Add(key, strings.Repeat("V", 1024))
	}

	capped := CapHeaders(massive, MaxHeaderCapture)
	totalBytes := 0
	for k, vals := range capped {
		for _, v := range vals {
			totalBytes += len(k) + len(v)
		}
	}
	if totalBytes == 0 || totalBytes > MaxHeaderCapture {
		t.Fatalf("total capped header bytes = %d, want in (0, %d]", totalBytes, MaxHeaderCapture)
	}

	smallCap := CapHeaders(http.Header{
		"A-First":  {"1234"},      // 7 + 4 = 11 bytes
		"B-Second": {"123456789"}, // 8 + 9 = 17 bytes (exceeds 20)
	}, 20)
	if len(smallCap) != 1 || smallCap.Get("A-First") != "1234" {
		t.Fatalf("smallCap = %v, want only A-First", smallCap)
	}
}

func TestReplayDoesNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "should-never-reach")
	}))
	defer targetSrv.Close()

	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, targetSrv.URL+"/secret", status)
			}))
			defer redirectSrv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			replayed, err := Replay(ctx, redirectSrv.URL, Entry{
				Method: http.MethodGet,
				Path:   "/login",
			}, nil)
			if err != nil {
				t.Fatalf("Replay() error: %v", err)
			}
			if replayed.StatusCode != status {
				t.Fatalf("StatusCode = %d, want %d", replayed.StatusCode, status)
			}
			if replayed.RespHeaders.Get("Location") != targetSrv.URL+"/secret" {
				t.Fatalf("Location header = %q, want %q", replayed.RespHeaders.Get("Location"), targetSrv.URL+"/secret")
			}
			if targetHits.Load() != 0 {
				t.Fatalf("redirect target was hit %d times, want 0", targetHits.Load())
			}
		})
	}
}

func TestReplaySSEBypassDoesNotHang(t *testing.T) {
	stopCh := make(chan struct{})
	defer close(stopCh)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: initial\n\n")
		flusher.Flush()

		select {
		case <-stopCh:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	insp := New(16, 16)
	defer func() { _ = insp.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	start := time.Now()
	replayed, err := Replay(ctx, srv.URL, Entry{
		Method: http.MethodGet,
		Path:   "/events",
	}, insp)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Replay() error: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Replay() on SSE stream took %v, expected immediate return", elapsed)
	}
	if !replayed.Bypassed {
		t.Fatal("replayed.Bypassed = false, want true")
	}
	if !replayed.Replayed {
		t.Fatal("replayed.Replayed = false, want true")
	}
	if replayed.StatusCode != http.StatusOK {
		t.Fatalf("replayed.StatusCode = %d, want 200", replayed.StatusCode)
	}
	if len(replayed.RespBody) != 0 {
		t.Fatalf("len(replayed.RespBody) = %d, want 0", len(replayed.RespBody))
	}

	if !insp.Flush(time.Second) {
		t.Fatal("inspector Flush timed out")
	}
	entries := insp.Entries()
	if len(entries) != 1 || !entries[0].Bypassed {
		t.Fatalf("expected 1 bypassed entry recorded, got %+v", entries)
	}
}
