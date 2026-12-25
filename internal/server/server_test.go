package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jrgil20/rift/internal/acl"
	"github.com/Jrgil20/rift/internal/mux"
	"github.com/Jrgil20/rift/internal/pki"
	"github.com/Jrgil20/rift/internal/protocol"
	"github.com/hashicorp/yamux"
)

func mustBundleAndServerTLS(t *testing.T, clientCNs ...string) (*pki.EphemeralBundle, *tls.Config) {
	t.Helper()

	bundle, err := pki.NewEphemeralBundle(clientCNs...)
	if err != nil {
		t.Fatalf("NewEphemeralBundle: %v", err)
	}
	srvTLS, err := pki.ServerTLSConfig(bundle.CAPEM, bundle.Server.CertPEM, bundle.Server.KeyPEM)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	return bundle, srvTLS
}

func dialControlClient(t *testing.T, addr string, bundle *pki.EphemeralBundle, cn string) (*yamux.Session, net.Conn) {
	t.Helper()

	pair, ok := bundle.Clients[cn]
	if !ok {
		t.Fatalf("missing client cert for %q", cn)
	}
	cliTLS, err := pki.ClientTLSConfig(bundle.CAPEM, pair.CertPEM, pair.KeyPEM, "localhost")
	if err != nil {
		t.Fatalf("ClientTLSConfig(%q): %v", cn, err)
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tlsConn, err := tls.DialWithDialer(dialer, "tcp", addr, cliTLS)
	if err != nil {
		t.Fatalf("tls.Dial(%q): %v", cn, err)
	}

	opts := mux.DefaultOptions()
	opts.KeepAliveInterval = 150 * time.Millisecond
	session, err := mux.NewClient(tlsConn, opts)
	if err != nil {
		_ = tlsConn.Close()
		t.Fatalf("mux.NewClient(%q): %v", cn, err)
	}

	ctrlStream, err := session.OpenStream()
	if err != nil {
		_ = session.Close()
		t.Fatalf("OpenStream(%q): %v", cn, err)
	}

	return session, ctrlStream
}

func registerTunnel(t *testing.T, ctrlStream net.Conn, req protocol.RegisterReq) protocol.RegisterResp {
	t.Helper()

	if err := protocol.WriteFrame(ctrlStream, protocol.MsgRegisterReq, req); err != nil {
		t.Fatalf("WriteFrame(MsgRegisterReq): %v", err)
	}

	msgType, payload, err := protocol.ReadFrame(ctrlStream)
	if err != nil {
		t.Fatalf("ReadFrame(MsgRegisterResp): %v", err)
	}
	if msgType != protocol.MsgRegisterResp {
		t.Fatalf("expected MsgRegisterResp (0x%02x), got 0x%02x", protocol.MsgRegisterResp, msgType)
	}

	resp, err := protocol.Decode[protocol.RegisterResp](payload)
	if err != nil {
		t.Fatalf("Decode(RegisterResp): %v", err)
	}
	return resp
}

func TestServerConfigValidation(t *testing.T) {
	_, srvTLS := mustBundleAndServerTLS(t, "client-a")

	if _, err := New(Config{TLSConfig: srvTLS}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for empty ControlAddr, got %v", err)
	}
	if _, err := New(Config{ControlAddr: "127.0.0.1:0"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil TLSConfig, got %v", err)
	}
}

func TestServerStartupAndCleanShutdown(t *testing.T) {
	_, srvTLS := mustBundleAndServerTLS(t, "client-a")

	srv, err := New(Config{
		ControlAddr: "127.0.0.1:0",
		HTTPAddr:    "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
		TLSConfig:   srvTLS,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if srv.ControlAddr() == "" {
		t.Fatal("expected non-empty ControlAddr")
	}
	if srv.HTTPAddr() == "" {
		t.Fatal("expected non-empty HTTPAddr")
	}
	if srv.MetricsAddr() == "" {
		t.Fatal("expected non-empty MetricsAddr")
	}

	if err := srv.Start(context.Background()); !errors.Is(err, ErrAlreadyStarted) {
		t.Fatalf("second Start error = %v, want %v", err, ErrAlreadyStarted)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	// Idempotent second Shutdown.
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
}

func TestServerUnknownSubdomainReturns502JSON(t *testing.T) {
	_, srvTLS := mustBundleAndServerTLS(t, "client-a")

	srv, err := New(Config{
		ControlAddr: "127.0.0.1:0",
		HTTPAddr:    "127.0.0.1:0",
		BaseDomain:  "localhost",
		TLSConfig:   srvTLS,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	req, err := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/hello", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = "missing.localhost"

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP Do: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}

	var body struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode JSON body: %v", err)
	}
	if body.Error != "bad_gateway" || body.Message != "tunnel not found" {
		t.Fatalf("unexpected body: %+v", body)
	}
}

func TestServerAntiSlowloris(t *testing.T) {
	_, srvTLS := mustBundleAndServerTLS(t, "client-a")

	srv, err := New(Config{
		ControlAddr:       "127.0.0.1:0",
		HTTPAddr:          "127.0.0.1:0",
		ReadHeaderTimeout: 100 * time.Millisecond,
		TLSConfig:         srvTLS,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	conn, err := net.DialTimeout("tcp", srv.HTTPAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("net.Dial: %v", err)
	}
	defer conn.Close()

	start := time.Now()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: app.localhost\r\n"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	_, readErr := conn.Read(buf)
	elapsed := time.Since(start)

	if readErr == nil {
		t.Fatal("expected server to close slowloris connection, but Read succeeded")
	}
	if elapsed < 80*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("slowloris close took %v, expected shortly after 100ms", elapsed)
	}
}

func TestServerMetricsAndPprof(t *testing.T) {
	_, srvTLS := mustBundleAndServerTLS(t, "client-a")

	srv, err := New(Config{
		ControlAddr: "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
		EnablePprof: true,
		TLSConfig:   srvTLS,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + srv.MetricsAddr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /metrics body: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", resp.StatusCode)
	}
	metricsText := string(raw)
	for _, metric := range []string{
		"rift_active_tunnels 0",
		"rift_takeovers_total 0",
		"rift_auth_rejections_total 0",
	} {
		if !strings.Contains(metricsText, metric) {
			t.Fatalf("/metrics missing %q in:\n%s", metric, metricsText)
		}
	}

	pprofResp, err := client.Get("http://" + srv.MetricsAddr() + "/debug/pprof/")
	if err != nil {
		t.Fatalf("GET /debug/pprof/: %v", err)
	}
	_ = pprofResp.Body.Close()
	if pprofResp.StatusCode != http.StatusOK {
		t.Fatalf("/debug/pprof/ status = %d, want 200", pprofResp.StatusCode)
	}
}

func TestServerL7HTTPTunnelAndControlLoop(t *testing.T) {
	bundle, srvTLS := mustBundleAndServerTLS(t, "web-client")

	srv, err := New(Config{
		ControlAddr: "127.0.0.1:0",
		HTTPAddr:    "127.0.0.1:0",
		BaseDomain:  "localhost",
		TLSConfig:   srvTLS,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	session, ctrlStream := dialControlClient(t, srv.ControlAddr(), bundle, "web-client")
	defer func() {
		_ = ctrlStream.Close()
		_ = session.Close()
	}()

	resp := registerTunnel(t, ctrlStream, protocol.RegisterReq{
		Mode:          "http",
		Subdomain:     "app",
		ClientVersion: "1.0",
	})
	if !resp.OK || resp.Takeover || resp.SessionID == "" {
		t.Fatalf("unexpected RegisterResp: %+v", resp)
	}
	if !strings.HasPrefix(resp.AssignedEndpoint, "app.localhost:") {
		t.Fatalf("AssignedEndpoint = %q, want app.localhost:<port>", resp.AssignedEndpoint)
	}

	// Verify Ping/Pong on Stream 1.
	const ts = int64(123456789)
	if err := protocol.WriteFrame(ctrlStream, protocol.MsgPing, protocol.Ping{TimestampNS: ts}); err != nil {
		t.Fatalf("WriteFrame(MsgPing): %v", err)
	}
	msgType, payload, err := protocol.ReadFrame(ctrlStream)
	if err != nil {
		t.Fatalf("ReadFrame(MsgPong): %v", err)
	}
	if msgType != protocol.MsgPong {
		t.Fatalf("expected MsgPong, got 0x%02x", msgType)
	}
	pong, err := protocol.Decode[protocol.Pong](payload)
	if err != nil || pong.TimestampNS != ts {
		t.Fatalf("Pong = %+v (err=%v), want TimestampNS=%d", pong, err, ts)
	}

	// Serve incoming HTTP requests over yamux streams.
	var backendWG sync.WaitGroup
	backendWG.Add(1)
	go func() {
		defer backendWG.Done()
		httpSrv := &http.Server{
			ReadHeaderTimeout: 2 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Tunnel", "ok")
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, "hello:"+r.URL.Path)
			}),
		}
		_ = httpSrv.Serve(session)
	}()

	httpReq, err := http.NewRequest(http.MethodGet, "http://"+srv.HTTPAddr()+"/v1/ping", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	httpReq.Host = resp.AssignedEndpoint

	client := &http.Client{Timeout: 3 * time.Second}
	httpResp, err := client.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTP Do: %v", err)
	}
	bodyBytes, err := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if httpResp.StatusCode != http.StatusCreated || string(bodyBytes) != "hello:/v1/ping" {
		t.Fatalf("unexpected HTTP response: status=%d body=%q", httpResp.StatusCode, string(bodyBytes))
	}

	// Close gracefully with ShutdownNotice.
	if err := protocol.WriteFrame(ctrlStream, protocol.MsgShutdownNotice, protocol.ShutdownNotice{Reason: "test done"}); err != nil {
		t.Fatalf("WriteFrame(MsgShutdownNotice): %v", err)
	}
	_ = ctrlStream.Close()
	_ = session.Close()
	backendWG.Wait()
}

func TestServerL4TCPTunnelAndTakeoverReuse(t *testing.T) {
	bundle, srvTLS := mustBundleAndServerTLS(t, "alpha", "beta")

	srv, err := New(Config{
		ControlAddr: "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
		TLSConfig:   srvTLS,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	startEchoLoop := func(sess *yamux.Session, wg *sync.WaitGroup) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				st, err := sess.AcceptStream()
				if err != nil {
					return
				}
				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					defer func() { _ = c.Close() }()
					_, _ = io.Copy(c, c)
				}(st)
			}
		}()
	}

	var echoWG sync.WaitGroup

	// 1. Alpha registers an ephemeral TCP tunnel (port 0).
	sess1, ctrl1 := dialControlClient(t, srv.ControlAddr(), bundle, "alpha")
	startEchoLoop(sess1, &echoWG)

	resp1 := registerTunnel(t, ctrl1, protocol.RegisterReq{
		Mode:       "tcp",
		RemotePort: 0,
	})
	if !resp1.OK || resp1.Takeover {
		t.Fatalf("resp1 = %+v, want OK=true Takeover=false", resp1)
	}

	_, portStr, err := net.SplitHostPort(resp1.AssignedEndpoint)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", resp1.AssignedEndpoint, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		t.Fatalf("invalid assigned port %q: %v", portStr, err)
	}

	verifyTCPEcho := func(endpoint, msg string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", endpoint, 2*time.Second)
		if err != nil {
			t.Fatalf("Dial(%s): %v", endpoint, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(c, msg); err != nil {
			t.Fatalf("WriteString: %v", err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		if string(got) != msg {
			t.Fatalf("echo = %q, want %q", string(got), msg)
		}
	}

	verifyTCPEcho(resp1.AssignedEndpoint, "before-takeover")

	// 2. Beta (different CN) tries to steal the same port -> ERR_RESOURCE_IN_USE.
	sessBeta, ctrlBeta := dialControlClient(t, srv.ControlAddr(), bundle, "beta")
	respBeta := registerTunnel(t, ctrlBeta, protocol.RegisterReq{
		Mode:       "tcp",
		RemotePort: port,
	})
	if respBeta.OK || respBeta.ErrorCode != protocol.ErrCodeResourceInUse {
		t.Fatalf("beta resp = %+v, want ErrorCode=%s", respBeta, protocol.ErrCodeResourceInUse)
	}
	_ = ctrlBeta.Close()
	_ = sessBeta.Close()

	// 3. Alpha reconnects on the SAME port while sess1 is still open -> atomic takeover reusing the listener!
	sess2, ctrl2 := dialControlClient(t, srv.ControlAddr(), bundle, "alpha")
	startEchoLoop(sess2, &echoWG)

	resp2 := registerTunnel(t, ctrl2, protocol.RegisterReq{
		Mode:       "tcp",
		RemotePort: port,
	})
	if !resp2.OK || !resp2.Takeover {
		t.Fatalf("resp2 = %+v, want OK=true Takeover=true", resp2)
	}
	if resp2.AssignedEndpoint != resp1.AssignedEndpoint {
		t.Fatalf("AssignedEndpoint changed on takeover: %q -> %q", resp1.AssignedEndpoint, resp2.AssignedEndpoint)
	}
	if resp2.SessionID == resp1.SessionID {
		t.Fatalf("expected new SessionID on takeover, got same %q", resp2.SessionID)
	}

	// Verify old session is evicted/closed by the server.
	select {
	case <-sess1.CloseChan():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for evicted session1 to close")
	}

	// Verify traffic still flows on the exact same TCP endpoint via sess2.
	verifyTCPEcho(resp2.AssignedEndpoint, "after-takeover")

	_ = ctrl1.Close()
	_ = sess1.Close()
	_ = ctrl2.Close()
	_ = sess2.Close()
	echoWG.Wait()
}

func TestServerACLAndMetricsCounters(t *testing.T) {
	bundle, srvTLS := mustBundleAndServerTLS(t, "svc-a")

	engine, err := acl.Parse([]byte(`
rules:
  - cn: "svc-a"
    allowed_subdomains: ["api", "web-*"]
    allowed_tcp_ports: [9000]
    max_tunnels: 1
`))
	if err != nil {
		t.Fatalf("acl.Parse: %v", err)
	}

	srv, err := New(Config{
		ControlAddr: "127.0.0.1:0",
		HTTPAddr:    "127.0.0.1:0",
		MetricsAddr: "127.0.0.1:0",
		ACL:         engine,
		TLSConfig:   srvTLS,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	// 1. Unauthorized TLS (no client cert) -> auth_rejections_total++
	badTLS := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // Intentional test for missing client cert.
	}
	if badConn, dialErr := tls.Dial("tcp", srv.ControlAddr(), badTLS); dialErr == nil {
		// In TLS 1.3, server sends certificate_required alert after handshake completes on client side.
		buf := make([]byte, 1)
		_ = badConn.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = badConn.Read(buf)
		_ = badConn.Close()
	}

	// 2. Unauthorized subdomain -> ERR_UNAUTHORIZED + auth_rejections_total++
	sessUnauth, ctrlUnauth := dialControlClient(t, srv.ControlAddr(), bundle, "svc-a")
	respUnauth := registerTunnel(t, ctrlUnauth, protocol.RegisterReq{
		Mode:      "http",
		Subdomain: "forbidden",
	})
	if respUnauth.OK || respUnauth.ErrorCode != protocol.ErrCodeUnauthorized {
		t.Fatalf("respUnauth = %+v, want %s", respUnauth, protocol.ErrCodeUnauthorized)
	}
	_ = ctrlUnauth.Close()
	_ = sessUnauth.Close()

	// 3. Register allowed subdomain "api".
	sess1, ctrl1 := dialControlClient(t, srv.ControlAddr(), bundle, "svc-a")
	resp1 := registerTunnel(t, ctrl1, protocol.RegisterReq{
		Mode:      "http",
		Subdomain: "api",
	})
	if !resp1.OK {
		t.Fatalf("resp1 = %+v, want OK=true", resp1)
	}

	// 4. Second distinct subdomain exceeds max_tunnels=1 -> ERR_MAX_TUNNELS.
	sessMax, ctrlMax := dialControlClient(t, srv.ControlAddr(), bundle, "svc-a")
	respMax := registerTunnel(t, ctrlMax, protocol.RegisterReq{
		Mode:      "http",
		Subdomain: "web-1",
	})
	if respMax.OK || respMax.ErrorCode != protocol.ErrCodeMaxTunnels {
		t.Fatalf("respMax = %+v, want %s", respMax, protocol.ErrCodeMaxTunnels)
	}
	_ = ctrlMax.Close()
	_ = sessMax.Close()

	// 5. Same-CN takeover of "api" MUST succeed even with max_tunnels=1!
	sess2, ctrl2 := dialControlClient(t, srv.ControlAddr(), bundle, "svc-a")
	resp2 := registerTunnel(t, ctrl2, protocol.RegisterReq{
		Mode:      "http",
		Subdomain: "api",
	})
	if !resp2.OK || !resp2.Takeover {
		t.Fatalf("resp2 = %+v, want OK=true Takeover=true", resp2)
	}

	// Check /metrics reflects 1 active tunnel, 1 takeover, >= 1 auth rejection.
	client := &http.Client{Timeout: 3 * time.Second}
	mResp, err := client.Get("http://" + srv.MetricsAddr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer mResp.Body.Close()

	var (
		activeFound   bool
		takeoverFound bool
		authRejOK     bool
	)
	scanner := bufio.NewScanner(bytes.NewReader(func() []byte {
		b, _ := io.ReadAll(mResp.Body)
		return b
	}()))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "rift_active_tunnels 1" {
			activeFound = true
		}
		if line == "rift_takeovers_total 1" {
			takeoverFound = true
		}
		if strings.HasPrefix(line, "rift_auth_rejections_total ") {
			valStr := strings.TrimPrefix(line, "rift_auth_rejections_total ")
			if v, err := strconv.Atoi(valStr); err == nil && v >= 1 {
				authRejOK = true
			}
		}
	}
	if !activeFound || !takeoverFound || !authRejOK {
		t.Fatalf("unexpected metrics: active=%v takeover=%v authRej=%v", activeFound, takeoverFound, authRejOK)
	}

	_ = ctrl1.Close()
	_ = sess1.Close()
	_ = ctrl2.Close()
	_ = sess2.Close()
}

func TestServerConcurrentMaxTunnelsRace(t *testing.T) {
	runRace := func(t *testing.T, mode string) {
		t.Helper()

		bundle, srvTLS := mustBundleAndServerTLS(t, "racer")
		engine, err := acl.Parse([]byte(`
rules:
  - cn: "racer"
    allowed_subdomains: ["app-*"]
    allowed_tcp_ports: [0]
    max_tunnels: 1
`))
		if err != nil {
			t.Fatalf("acl.Parse: %v", err)
		}

		srv, err := New(Config{
			ControlAddr: "127.0.0.1:0",
			HTTPAddr:    "127.0.0.1:0",
			ACL:         engine,
			TLSConfig:   srvTLS,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := srv.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutCtx); err != nil {
				t.Errorf("Shutdown: %v", err)
			}
		}()

		const racers = 16
		type clientConn struct {
			sess *yamux.Session
			ctrl net.Conn
		}
		conns := make([]clientConn, racers)
		for i := range racers {
			sess, ctrl := dialControlClient(t, srv.ControlAddr(), bundle, "racer")
			conns[i] = clientConn{sess: sess, ctrl: ctrl}
		}
		defer func() {
			for _, c := range conns {
				_ = c.ctrl.Close()
				_ = c.sess.Close()
			}
		}()

		var (
			succeeded  atomic.Int32
			maxTunnels atomic.Int32
			wg         sync.WaitGroup
		)
		start := make(chan struct{})
		wg.Add(racers)

		for i := range racers {
			go func(idx int, c clientConn) {
				defer wg.Done()
				<-start

				req := protocol.RegisterReq{Mode: mode}
				if mode == "http" {
					req.Subdomain = fmt.Sprintf("app-%d", idx)
				} else {
					req.RemotePort = 0
				}

				if err := protocol.WriteFrame(c.ctrl, protocol.MsgRegisterReq, req); err != nil {
					t.Errorf("WriteFrame(%d): %v", idx, err)
					return
				}
				msgType, payload, err := protocol.ReadFrame(c.ctrl)
				if err != nil {
					t.Errorf("ReadFrame(%d): %v", idx, err)
					return
				}
				if msgType != protocol.MsgRegisterResp {
					t.Errorf("msgType(%d) = 0x%02x, want MsgRegisterResp", idx, msgType)
					return
				}
				resp, err := protocol.Decode[protocol.RegisterResp](payload)
				if err != nil {
					t.Errorf("Decode(%d): %v", idx, err)
					return
				}
				if resp.OK {
					succeeded.Add(1)
					return
				}
				if resp.ErrorCode == protocol.ErrCodeMaxTunnels {
					maxTunnels.Add(1)
					return
				}
				t.Errorf("unexpected error resp(%d): %+v", idx, resp)
			}(i, conns[i])
		}

		close(start)
		wg.Wait()

		if got := succeeded.Load(); got != 1 {
			t.Fatalf("%s succeeded = %d, want 1", mode, got)
		}
		if got := maxTunnels.Load(); got != racers-1 {
			t.Fatalf("%s ERR_MAX_TUNNELS = %d, want %d", mode, got, racers-1)
		}
	}

	t.Run("http", func(t *testing.T) {
		runRace(t, "http")
	})
	t.Run("tcp_ephemeral", func(t *testing.T) {
		runRace(t, "tcp")
	})
}

func TestServerAcceptStreamTimeout(t *testing.T) {
	bundle, srvTLS := mustBundleAndServerTLS(t, "staller")

	srv, err := New(Config{
		ControlAddr:     "127.0.0.1:0",
		RegisterTimeout: 150 * time.Millisecond,
		TLSConfig:       srvTLS,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	}()

	pair := bundle.Clients["staller"]
	cliTLS, err := pki.ClientTLSConfig(bundle.CAPEM, pair.CertPEM, pair.KeyPEM, "localhost")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tlsConn, err := tls.DialWithDialer(dialer, "tcp", srv.ControlAddr(), cliTLS)
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}

	opts := mux.DefaultOptions()
	opts.KeepAliveInterval = 5 * time.Second
	session, err := mux.NewClient(tlsConn, opts)
	if err != nil {
		_ = tlsConn.Close()
		t.Fatalf("mux.NewClient: %v", err)
	}
	defer func() { _ = session.Close() }()

	// Intentionally do NOT open Stream 1 (RegisterReq); server must close session after RegisterTimeout.
	start := time.Now()
	select {
	case <-session.CloseChan():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for server to close stalled yamux session")
	}
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond || elapsed > 1500*time.Millisecond {
		t.Fatalf("stalled session closed after %v, expected shortly after 150ms", elapsed)
	}
}

func TestServerPprofRequiresLoopback(t *testing.T) {
	_, srvTLS := mustBundleAndServerTLS(t, "client-a")

	rejectedAddrs := []string{
		"0.0.0.0:9090",
		":9090",
		"[::]:9090",
		"192.168.1.50:9090",
		"example.com:9090",
		"not-a-host-port",
	}
	for _, addr := range rejectedAddrs {
		t.Run("reject/"+addr, func(t *testing.T) {
			_, err := New(Config{
				ControlAddr: "127.0.0.1:0",
				MetricsAddr: addr,
				EnablePprof: true,
				TLSConfig:   srvTLS,
			})
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New(MetricsAddr=%q, EnablePprof=true) error = %v, want %v", addr, err, ErrInvalidConfig)
			}
		})
	}

	allowedAddrs := []string{
		"127.0.0.1:0",
		"[::1]:0",
		"localhost:0",
	}
	for _, addr := range allowedAddrs {
		t.Run("allow/"+addr, func(t *testing.T) {
			srv, err := New(Config{
				ControlAddr: "127.0.0.1:0",
				MetricsAddr: addr,
				EnablePprof: true,
				TLSConfig:   srvTLS,
			})
			if err != nil {
				t.Fatalf("New(MetricsAddr=%q, EnablePprof=true) unexpected error = %v", addr, err)
			}
			_ = srv.Shutdown(context.Background())
		})
	}

	// Non-loopback MetricsAddr is allowed when EnablePprof is false.
	srv, err := New(Config{
		ControlAddr: "127.0.0.1:0",
		MetricsAddr: "0.0.0.0:9090",
		EnablePprof: false,
		TLSConfig:   srvTLS,
	})
	if err != nil {
		t.Fatalf("New(MetricsAddr=0.0.0.0:9090, EnablePprof=false) unexpected error = %v", err)
	}
	_ = srv.Shutdown(context.Background())
}

func TestIsValidSubdomainRFC1123(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	label64 := strings.Repeat("a", 64)
	max253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 61)
	over254 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 62)

	cases := []struct {
		sub  string
		want bool
	}{
		{sub: "a", want: true},
		{sub: "0", want: true},
		{sub: "api", want: true},
		{sub: "web-1", want: true},
		{sub: "v1.api-2", want: true},
		{sub: label63, want: true},
		{sub: max253, want: true},
		{sub: "", want: false},
		{sub: "-api", want: false},
		{sub: "api-", want: false},
		{sub: "v1.-api", want: false},
		{sub: ".api", want: false},
		{sub: "api.", want: false},
		{sub: "a..b", want: false},
		{sub: "api_v1", want: false},
		{sub: "API", want: false},
		{sub: "api/v1", want: false},
		{sub: "api:8080", want: false},
		{sub: label64, want: false},
		{sub: over254, want: false},
	}

	for _, tc := range cases {
		if got := isValidSubdomain(tc.sub); got != tc.want {
			t.Errorf("isValidSubdomain(%q) = %v, want %v", tc.sub, got, tc.want)
		}
	}
}
