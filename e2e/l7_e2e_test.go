package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // Required by RFC 6455 Sec-WebSocket-Accept handshake.
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jrgil20/rift/internal/client"
	"github.com/Jrgil20/rift/internal/inspector"
	"github.com/Jrgil20/rift/internal/mux"
	"github.com/Jrgil20/rift/internal/server"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func wsAcceptKey(clientKey string) string {
	sum := sha1.Sum([]byte(clientKey + wsGUID)) //nolint:gosec // RFC 6455 handshake key derivation.
	return base64.StdEncoding.EncodeToString(sum[:])
}

func wsWriteFrame(w io.Writer, masked bool, opcode byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0f)

	n := len(payload)
	hdrLen := 2
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	var maskKey [4]byte
	if masked {
		hdr[1] |= 0x80
		maskKey = [4]byte{0x12, 0x34, 0x56, 0x78}
		copy(hdr[hdrLen:hdrLen+4], maskKey[:])
		hdrLen += 4
	}

	frame := make([]byte, hdrLen+n)
	copy(frame[:hdrLen], hdr[:hdrLen])
	copy(frame[hdrLen:], payload)
	if masked {
		for i := 0; i < n; i++ {
			frame[hdrLen+i] ^= maskKey[i%4]
		}
	}

	_, err := w.Write(frame)
	return err
}

func wsReadFrame(r *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}

	opcode := hdr[0] & 0x0f
	masked := (hdr[1] & 0x80) != 0
	payloadLen := uint64(hdr[1] & 0x7f)

	switch payloadLen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		payloadLen = binary.BigEndian.Uint64(ext[:])
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}

	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}

	return opcode, payload, nil
}

func newHTTPTestClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     30 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

func TestGateF4_MultiSubdomainConcurrent100(t *testing.T) {
	bundle, srvTLS := mustBundleAndTLS(t, "client-app1", "client-app2")

	srv := startE2EServer(t, server.Config{
		HTTPAddr:   "127.0.0.1:0",
		BaseDomain: "localhost",
		TLSConfig:  srvTLS,
		MuxOptions: mux.DefaultOptions(),
	})

	newBackend := func(appName string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			status := http.StatusOK
			switch r.Method {
			case http.MethodPost:
				status = http.StatusCreated
			case http.MethodPut:
				status = http.StatusAccepted
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Backend-App", appName)
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"app":      appName,
				"method":   r.Method,
				"path":     r.URL.Path,
				"query":    r.URL.RawQuery,
				"trace_id": r.Header.Get("X-Trace-Id"),
				"body":     string(body),
			})
		}))
	}

	be1 := newBackend("app1")
	defer be1.Close()
	be2 := newBackend("app2")
	defer be2.Close()

	rc1 := startE2EClient(t, client.Config{
		ServerAddr: srv.ControlAddr(),
		LocalAddr:  strings.TrimPrefix(be1.URL, "http://"),
		Mode:       "http",
		Subdomain:  "app1",
		TLSConfig:  mustClientTLS(t, bundle, "client-app1"),
	})
	rc2 := startE2EClient(t, client.Config{
		ServerAddr: srv.ControlAddr(),
		LocalAddr:  strings.TrimPrefix(be2.URL, "http://"),
		Mode:       "http",
		Subdomain:  "app2",
		TLSConfig:  mustClientTLS(t, bundle, "client-app2"),
	})

	waitForStatus(t, rc1.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
		return ev.Status == client.StatusOnline
	})
	waitForStatus(t, rc2.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
		return ev.Status == client.StatusOnline
	})

	httpClient := newHTTPTestClient(5 * time.Second)
	defer httpClient.CloseIdleConnections()

	// Verify unknown subdomain returns 502 JSON.
	missingReq, err := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/check", nil)
	if err != nil {
		t.Fatalf("NewRequest missing: %v", err)
	}
	missingReq.Host = "missing.localhost"
	missingResp, err := httpClient.Do(missingReq)
	if err != nil {
		t.Fatalf("Do missing: %v", err)
	}
	var errJSON struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	decodeErr := json.NewDecoder(missingResp.Body).Decode(&errJSON)
	_ = missingResp.Body.Close()
	if missingResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("missing.localhost status = %d, want 502", missingResp.StatusCode)
	}
	if decodeErr != nil || errJSON.Error != "bad_gateway" || errJSON.Message != "tunnel not found" {
		t.Fatalf("missing.localhost JSON = %+v (err=%v)", errJSON, decodeErr)
	}

	const perApp = 100
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut}
	wantStatus := map[string]int{
		http.MethodGet:  http.StatusOK,
		http.MethodPost: http.StatusCreated,
		http.MethodPut:  http.StatusAccepted,
	}

	errCh := make(chan error, perApp*2)
	var wg sync.WaitGroup

	for _, app := range []string{"app1", "app2"} {
		for idx := 0; idx < perApp; idx++ {
			wg.Add(1)
			go func(appName string, reqIdx int) {
				defer wg.Done()

				method := methods[reqIdx%len(methods)]
				traceID := fmt.Sprintf("%s-%03d", appName, reqIdx)
				query := fmt.Sprintf("app=%s&idx=%d", appName, reqIdx)
				var reqBody string
				var bodyReader io.Reader
				if method != http.MethodGet {
					reqBody = fmt.Sprintf("payload-%s-%d", appName, reqIdx)
					bodyReader = strings.NewReader(reqBody)
				}

				req, rerr := http.NewRequest(method, "http://"+srv.HTTPAddr()+"/items?"+query, bodyReader)
				if rerr != nil {
					errCh <- fmt.Errorf("%s: NewRequest: %w", traceID, rerr)
					return
				}
				req.Host = appName + ".localhost"
				req.Header.Set("X-Trace-Id", traceID)

				resp, derr := httpClient.Do(req)
				if derr != nil {
					errCh <- fmt.Errorf("%s: Do: %w", traceID, derr)
					return
				}
				defer func() { _ = resp.Body.Close() }()

				if resp.StatusCode != wantStatus[method] {
					errCh <- fmt.Errorf("%s: status = %d, want %d", traceID, resp.StatusCode, wantStatus[method])
					return
				}
				if gotHdr := resp.Header.Get("X-Backend-App"); gotHdr != appName {
					errCh <- fmt.Errorf("%s: X-Backend-App = %q, want %q", traceID, gotHdr, appName)
					return
				}

				var got map[string]string
				if jerr := json.NewDecoder(resp.Body).Decode(&got); jerr != nil {
					errCh <- fmt.Errorf("%s: decode JSON: %w", traceID, jerr)
					return
				}
				if got["app"] != appName || got["method"] != method || got["query"] != query || got["trace_id"] != traceID || got["body"] != reqBody {
					errCh <- fmt.Errorf("%s: cross-talk or mismatch: %+v", traceID, got)
					return
				}
				errCh <- nil
			}(app, idx)
		}
	}

	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			t.Fatal(e)
		}
	}
}

func TestGateF4_WebSocket100Frames(t *testing.T) {
	bundle, srvTLS := mustBundleAndTLS(t, "ws-client")

	srv := startE2EServer(t, server.Config{
		HTTPAddr:   "127.0.0.1:0",
		BaseDomain: "localhost",
		TLSConfig:  srvTLS,
		MuxOptions: mux.DefaultOptions(),
	})

	wsServerErr := make(chan error, 1)
	wsBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "missing websocket upgrade", http.StatusBadRequest)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		if key == "" {
			http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			wsServerErr <- err
			return
		}
		defer func() { _ = conn.Close() }()

		respHeaders := fmt.Sprintf(
			"HTTP/1.1 101 Switching Protocols\r\n"+
				"Upgrade: websocket\r\n"+
				"Connection: Upgrade\r\n"+
				"Sec-WebSocket-Accept: %s\r\n\r\n",
			wsAcceptKey(key),
		)
		if _, err := bufrw.WriteString(respHeaders); err != nil {
			wsServerErr <- err
			return
		}
		if err := bufrw.Flush(); err != nil {
			wsServerErr <- err
			return
		}

		for {
			opcode, payload, err := wsReadFrame(bufrw.Reader)
			if err != nil {
				wsServerErr <- nil
				return
			}
			switch opcode {
			case 0x8: // close
				_ = wsWriteFrame(conn, false, 0x8, nil)
				wsServerErr <- nil
				return
			case 0x1: // text
				if err := wsWriteFrame(conn, false, 0x1, payload); err != nil {
					wsServerErr <- err
					return
				}
			}
		}
	}))
	defer wsBackend.Close()

	insp := inspector.New(32, 64)
	defer func() { _ = insp.Close() }()

	rc := startE2EClient(t, client.Config{
		ServerAddr: srv.ControlAddr(),
		LocalAddr:  strings.TrimPrefix(wsBackend.URL, "http://"),
		Mode:       "http",
		Subdomain:  "ws",
		TLSConfig:  mustClientTLS(t, bundle, "ws-client"),
		Inspector:  insp,
	})

	waitForStatus(t, rc.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
		return ev.Status == client.StatusOnline
	})

	rawConn, err := net.DialTimeout("tcp", srv.HTTPAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial HTTPAddr: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))

	const wsKey = "dGhlIHNhbXBsZSBub25jZQ=="
	upgradeReq, err := http.NewRequest(http.MethodGet, "http://ws.localhost/echo", nil)
	if err != nil {
		t.Fatalf("NewRequest WS: %v", err)
	}
	upgradeReq.Header.Set("Upgrade", "websocket")
	upgradeReq.Header.Set("Connection", "Upgrade")
	upgradeReq.Header.Set("Sec-WebSocket-Key", wsKey)
	upgradeReq.Header.Set("Sec-WebSocket-Version", "13")

	if err := upgradeReq.Write(rawConn); err != nil {
		t.Fatalf("write WS upgrade request: %v", err)
	}

	br := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(br, upgradeReq)
	if err != nil {
		t.Fatalf("read WS upgrade response: %v", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("WS status = %d, want 101", resp.StatusCode)
	}
	if gotAccept := resp.Header.Get("Sec-WebSocket-Accept"); gotAccept != wsAcceptKey(wsKey) {
		t.Fatalf("Sec-WebSocket-Accept = %q, want %q", gotAccept, wsAcceptKey(wsKey))
	}

	const totalFrames = 100
	for i := 0; i < totalFrames; i++ {
		msg := fmt.Sprintf("ws-frame-%03d", i)
		if i%25 == 0 {
			// Exercise 16-bit extended length framing (>125 bytes) periodically.
			msg += "-" + strings.Repeat("x", 150)
		}
		if err := wsWriteFrame(rawConn, true, 0x1, []byte(msg)); err != nil {
			t.Fatalf("write frame %d: %v", i, err)
		}
		opcode, echoed, err := wsReadFrame(br)
		if err != nil {
			t.Fatalf("read frame %d: %v", i, err)
		}
		if opcode != 0x1 || string(echoed) != msg {
			t.Fatalf("frame %d mismatch: opcode=%d len=%d want=%d", i, opcode, len(echoed), len(msg))
		}
	}

	_ = wsWriteFrame(rawConn, true, 0x8, nil)
	_ = rawConn.Close()

	select {
	case err := <-wsServerErr:
		if err != nil {
			t.Fatalf("wsBackend error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for wsBackend handler exit")
	}

	if !insp.Flush(2 * time.Second) {
		t.Fatal("inspector flush timed out")
	}
	entries := insp.Entries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 inspector entry, got %d", len(entries))
	}
	if !entries[0].Bypassed {
		t.Fatalf("expected inspector entry Bypassed == true for WebSocket upgrade")
	}
}

func TestGateF5_Payload200KB_Truncation64KB(t *testing.T) {
	const payloadSize = 200 * 1024
	payload := bytes.Repeat([]byte("RIFT200K"), payloadSize/8)
	wantHash := sha256.Sum256(payload)

	bundle, srvTLS := mustBundleAndTLS(t, "trunc-client")
	srv := startE2EServer(t, server.Config{
		HTTPAddr:   "127.0.0.1:0",
		BaseDomain: "localhost",
		TLSConfig:  srvTLS,
		MuxOptions: mux.DefaultOptions(),
	})

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer backend.Close()

	insp := inspector.New(16, 64)
	defer func() { _ = insp.Close() }()

	rc := startE2EClient(t, client.Config{
		ServerAddr: srv.ControlAddr(),
		LocalAddr:  strings.TrimPrefix(backend.URL, "http://"),
		Mode:       "http",
		Subdomain:  "big",
		TLSConfig:  mustClientTLS(t, bundle, "trunc-client"),
		Inspector:  insp,
	})
	waitForStatus(t, rc.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
		return ev.Status == client.StatusOnline
	})

	httpClient := newHTTPTestClient(5 * time.Second)
	defer httpClient.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/blob", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = "big.localhost"

	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP Do: %v", err)
	}
	gotBody, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("ReadAll: %v", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if len(gotBody) != payloadSize {
		t.Fatalf("received %d bytes, want %d", len(gotBody), payloadSize)
	}
	if gotHash := sha256.Sum256(gotBody); gotHash != wantHash {
		t.Fatalf("SHA-256 mismatch: got %x, want %x", gotHash, wantHash)
	}

	if !insp.Flush(2 * time.Second) {
		t.Fatal("inspector flush timed out")
	}
	entries := insp.Entries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 inspector entry, got %d", len(entries))
	}
	entry := entries[0]
	if len(entry.RespBody) != inspector.MaxBodyCapture {
		t.Fatalf("captured RespBody len = %d, want %d", len(entry.RespBody), inspector.MaxBodyCapture)
	}
	if !bytes.Equal(entry.RespBody, payload[:inspector.MaxBodyCapture]) {
		t.Fatal("captured RespBody prefix mismatch")
	}
	if !entry.RespTruncated {
		t.Fatal("expected RespTruncated == true")
	}
	if entry.BytesOut != payloadSize {
		t.Fatalf("BytesOut = %d, want %d", entry.BytesOut, payloadSize)
	}
	if entry.Bypassed {
		t.Fatal("expected Bypassed == false")
	}
}

func TestGateF5_SSE_LiveStreamingBypass(t *testing.T) {
	const totalEvents = 5

	bundle, srvTLS := mustBundleAndTLS(t, "sse-client")
	srv := startE2EServer(t, server.Config{
		HTTPAddr:   "127.0.0.1:0",
		BaseDomain: "localhost",
		TLSConfig:  srvTLS,
		MuxOptions: mux.DefaultOptions(),
	})

	gates := make([]chan struct{}, totalEvents-1)
	for i := range gates {
		gates[i] = make(chan struct{})
	}

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		for i := 0; i < totalEvents; i++ {
			_, _ = fmt.Fprintf(w, "data: event-%d\n\n", i+1)
			flusher.Flush()
			if i < totalEvents-1 {
				select {
				case <-gates[i]:
				case <-r.Context().Done():
					return
				}
			}
		}
	}))
	defer backend.Close()

	insp := inspector.New(16, 64)
	defer func() { _ = insp.Close() }()

	rc := startE2EClient(t, client.Config{
		ServerAddr: srv.ControlAddr(),
		LocalAddr:  strings.TrimPrefix(backend.URL, "http://"),
		Mode:       "http",
		Subdomain:  "sse",
		TLSConfig:  mustClientTLS(t, bundle, "sse-client"),
		Inspector:  insp,
	})
	waitForStatus(t, rc.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
		return ev.Status == client.StatusOnline
	})

	httpClient := newHTTPTestClient(5 * time.Second)
	defer httpClient.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/events", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = "sse.localhost"

	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("SSE HTTP Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("SSE Content-Type = %q", ct)
	}

	br := bufio.NewReader(resp.Body)
	for i := 0; i < totalEvents; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE event %d: %v", i+1, err)
		}
		wantLine := fmt.Sprintf("data: event-%d\n", i+1)
		if line != wantLine {
			t.Fatalf("event %d line = %q, want %q", i+1, line, wantLine)
		}
		sep, err := br.ReadString('\n')
		if err != nil || sep != "\n" {
			t.Fatalf("event %d separator = %q (%v), want blank line", i+1, sep, err)
		}
		if i < totalEvents-1 {
			// Unblock next event ONLY after client has received current event.
			close(gates[i])
		}
	}

	_, _ = io.Copy(io.Discard, br)
	_ = resp.Body.Close()

	if !insp.Flush(2 * time.Second) {
		t.Fatal("inspector flush timed out")
	}
	entries := insp.Entries()
	if len(entries) != 1 {
		t.Fatalf("expected 1 inspector entry, got %d", len(entries))
	}
	if !entries[0].Bypassed {
		t.Fatal("expected Bypassed == true for SSE stream")
	}
	if len(entries[0].RespBody) != 0 {
		t.Fatalf("expected empty RespBody for bypassed SSE stream, got %d bytes", len(entries[0].RespBody))
	}
}

func TestGateF5_ReplayAndSaturation(t *testing.T) {
	t.Run("replay_post", func(t *testing.T) {
		bundle, srvTLS := mustBundleAndTLS(t, "replay-client")
		srv := startE2EServer(t, server.Config{
			HTTPAddr:   "127.0.0.1:0",
			BaseDomain: "localhost",
			TLSConfig:  srvTLS,
			MuxOptions: mux.DefaultOptions(),
		})

		type recordedReq struct {
			method string
			path   string
			sig    string
			body   string
		}
		receivedCh := make(chan recordedReq, 8)
		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			receivedCh <- recordedReq{
				method: r.Method,
				path:   r.URL.RequestURI(),
				sig:    r.Header.Get("X-Webhook-Sig"),
				body:   string(b),
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		defer backend.Close()

		insp := inspector.New(32, 64)
		defer func() { _ = insp.Close() }()

		rc := startE2EClient(t, client.Config{
			ServerAddr: srv.ControlAddr(),
			LocalAddr:  strings.TrimPrefix(backend.URL, "http://"),
			Mode:       "http",
			Subdomain:  "hooks",
			TLSConfig:  mustClientTLS(t, bundle, "replay-client"),
			Inspector:  insp,
		})
		waitForStatus(t, rc.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
			return ev.Status == client.StatusOnline
		})

		httpClient := newHTTPTestClient(5 * time.Second)
		defer httpClient.CloseIdleConnections()

		const payload = `{"event":"invoice.paid","amount":1999}`
		req, err := http.NewRequest(http.MethodPost, "http://"+srv.HTTPAddr()+"/webhook?src=stripe", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = "hooks.localhost"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Webhook-Sig", "sig-42")

		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("POST Do: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST status = %d, want 201", resp.StatusCode)
		}

		origRec := <-receivedCh
		if origRec.method != http.MethodPost || origRec.path != "/webhook?src=stripe" || origRec.sig != "sig-42" || origRec.body != payload {
			t.Fatalf("unexpected initial backend request: %+v", origRec)
		}

		if !insp.Flush(2 * time.Second) {
			t.Fatal("inspector flush 1 timed out")
		}
		entries := insp.Entries()
		if len(entries) != 1 {
			t.Fatalf("expected 1 entry before replay, got %d", len(entries))
		}
		if entries[0].Replayed {
			t.Fatal("initial entry unexpectedly marked Replayed == true")
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		replayed, err := rc.client.Replay(ctx, entries[0])
		if err != nil {
			t.Fatalf("client.Replay: %v", err)
		}
		if !replayed.Replayed || replayed.StatusCode != http.StatusCreated {
			t.Fatalf("unexpected replayed entry: %+v", replayed)
		}

		replayRec := <-receivedCh
		if replayRec != origRec {
			t.Fatalf("replayed backend request mismatch: got %+v, want %+v", replayRec, origRec)
		}

		if !insp.Flush(2 * time.Second) {
			t.Fatal("inspector flush 2 timed out")
		}
		allEntries := insp.Entries()
		if len(allEntries) != 2 {
			t.Fatalf("expected 2 entries after replay, got %d", len(allEntries))
		}
		if !allEntries[1].Replayed {
			t.Fatal("expected second inspector entry Replayed == true")
		}
	})

	t.Run("paused_saturation_non_blocking", func(t *testing.T) {
		bundle, srvTLS := mustBundleAndTLS(t, "sat-client")
		srv := startE2EServer(t, server.Config{
			HTTPAddr:   "127.0.0.1:0",
			BaseDomain: "localhost",
			TLSConfig:  srvTLS,
			MuxOptions: mux.DefaultOptions(),
		})

		backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}))
		defer backend.Close()

		const bufCap = 64
		insp := inspector.NewPaused(500, bufCap)
		defer func() { _ = insp.Close() }()

		rc := startE2EClient(t, client.Config{
			ServerAddr: srv.ControlAddr(),
			LocalAddr:  strings.TrimPrefix(backend.URL, "http://"),
			Mode:       "http",
			Subdomain:  "sat",
			TLSConfig:  mustClientTLS(t, bundle, "sat-client"),
			Inspector:  insp,
		})
		waitForStatus(t, rc.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
			return ev.Status == client.StatusOnline
		})

		httpClient := newHTTPTestClient(5 * time.Second)
		defer httpClient.CloseIdleConnections()

		const totalReqs = 200
		const workers = 10
		jobs := make(chan int, totalReqs)
		for i := 0; i < totalReqs; i++ {
			jobs <- i
		}
		close(jobs)

		errCh := make(chan error, totalReqs)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s/ping?i=%d", srv.HTTPAddr(), idx), nil)
					if err != nil {
						errCh <- err
						continue
					}
					req.Host = "sat.localhost"
					resp, err := httpClient.Do(req)
					if err != nil {
						errCh <- err
						continue
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						errCh <- fmt.Errorf("request %d status = %d, want 200", idx, resp.StatusCode)
						continue
					}
					errCh <- nil
				}
			}()
		}

		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("tunnel requests blocked under paused/saturated inspector")
		}
		close(errCh)
		for err := range errCh {
			if err != nil {
				t.Fatal(err)
			}
		}

		wantDrops := uint64(totalReqs - bufCap)
		if got := insp.DroppedEvents(); got == 0 || got != wantDrops {
			t.Fatalf("DroppedEvents() = %d, want %d (> 0)", got, wantDrops)
		}
	})
}
