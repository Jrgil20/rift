package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jrgil20/rift/internal/client"
	"github.com/Jrgil20/rift/internal/faultnet"
	"github.com/Jrgil20/rift/internal/mux"
	"github.com/Jrgil20/rift/internal/server"
)

func startTCPEchoServer(t *testing.T) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp echo: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})

	return ln.Addr().String()
}

func assertTCPEcho(t *testing.T, addr, payload string) {
	t.Helper()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write echo payload: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo payload: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo mismatch: got %q, want %q", string(got), payload)
	}
}

func TestGateF3_L4_10MB_ConcurrentSHA256(t *testing.T) {
	const (
		numStreams  = 10
		payloadSize = 10 * 1024 * 1024 // 10 MB per stream
	)

	bundle, srvTLS := mustBundleAndTLS(t, "l4-perf")
	cliTLS := mustClientTLS(t, bundle, "l4-perf")

	srv := startE2EServer(t, server.Config{
		TLSConfig:  srvTLS,
		MuxOptions: mux.DefaultOptions(),
	})
	echoAddr := startTCPEchoServer(t)

	rc := startE2EClient(t, client.Config{
		ServerAddr: srv.ControlAddr(),
		LocalAddr:  echoAddr,
		Mode:       "tcp",
		RemotePort: 0,
		TLSConfig:  cliTLS,
		MuxOptions: mux.DefaultOptions(),
	})

	onlineEv := waitForStatus(t, rc.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
		return ev.Status == client.StatusOnline
	})
	endpoint := onlineEv.AssignedEndpoint
	if endpoint == "" {
		t.Fatal("expected non-empty AssignedEndpoint")
	}

	errCh := make(chan error, numStreams)
	var wg sync.WaitGroup

	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(streamID int) {
			defer wg.Done()

			pattern := []byte(fmt.Sprintf("stream-%02d-0123456789abcdef-", streamID))
			payload := bytes.Repeat(pattern, payloadSize/len(pattern)+1)[:payloadSize]
			wantSum := sha256.Sum256(payload)

			conn, err := net.DialTimeout("tcp", endpoint, 3*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("stream %d dial: %w", streamID, err)
				return
			}
			defer func() { _ = conn.Close() }()

			if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
				errCh <- fmt.Errorf("stream %d set deadline: %w", streamID, err)
				return
			}

			writeErrCh := make(chan error, 1)
			go func() {
				const chunkSize = 64 * 1024
				for off := 0; off < len(payload); off += chunkSize {
					end := off + chunkSize
					if end > len(payload) {
						end = len(payload)
					}
					if _, werr := conn.Write(payload[off:end]); werr != nil {
						writeErrCh <- werr
						return
					}
				}
				if tcpConn, ok := conn.(*net.TCPConn); ok {
					_ = tcpConn.CloseWrite()
				}
				writeErrCh <- nil
			}()

			hasher := sha256.New()
			n, readErr := io.CopyN(hasher, conn, payloadSize)
			writeErr := <-writeErrCh
			if writeErr != nil {
				errCh <- fmt.Errorf("stream %d write: %w", streamID, writeErr)
				return
			}
			if readErr != nil || n != payloadSize {
				errCh <- fmt.Errorf("stream %d read (%d/%d): %w", streamID, n, payloadSize, readErr)
				return
			}

			var gotSum [sha256.Size]byte
			copy(gotSum[:], hasher.Sum(nil))
			if gotSum != wantSum {
				errCh <- fmt.Errorf("stream %d sha256 mismatch: got %x, want %x", streamID, gotSum, wantSum)
				return
			}
			errCh <- nil
		}(i)
	}

	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestGateF3_L4_AbruptRST_ReconnectUnder2s(t *testing.T) {
	bundle, srvTLS := mustBundleAndTLS(t, "l4-rst")
	cliTLS := mustClientTLS(t, bundle, "l4-rst")

	srv := startE2EServer(t, server.Config{
		TLSConfig:  srvTLS,
		MuxOptions: mux.DefaultOptions(),
	})
	echoAddr := startTCPEchoServer(t)

	var (
		connMu sync.Mutex
		conns  []*faultnet.FaultConn
	)
	dialCtx := func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		fc := faultnet.New(raw)
		connMu.Lock()
		conns = append(conns, fc)
		connMu.Unlock()
		return fc, nil
	}

	rc := startE2EClient(t, client.Config{
		ServerAddr:     srv.ControlAddr(),
		LocalAddr:      echoAddr,
		Mode:           "tcp",
		RemotePort:     0,
		TLSConfig:      cliTLS,
		MuxOptions:     mux.DefaultOptions(),
		DialContext:    dialCtx,
		InitialBackoff: 20 * time.Millisecond,
		MaxBackoff:     80 * time.Millisecond,
	})

	ev1 := waitForStatus(t, rc.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
		return ev.Status == client.StatusOnline
	})
	assertTCPEcho(t, ev1.AssignedEndpoint, "before-rst")

	connMu.Lock()
	if len(conns) == 0 {
		connMu.Unlock()
		t.Fatal("expected at least one dialed FaultConn")
	}
	activeConn := conns[0]
	connMu.Unlock()

	rstStart := time.Now()
	activeConn.SetAbruptReset(true)

	ev2 := waitForStatus(t, rc.statusCh, 2*time.Second, func(ev client.StatusEvent) bool {
		return (ev.Status == client.StatusOnline || ev.Status == client.StatusTakeover) && ev.Reconnects >= 1
	})
	assertTCPEcho(t, ev2.AssignedEndpoint, "after-rst")

	if elapsed := time.Since(rstStart); elapsed >= 2*time.Second {
		t.Fatalf("reconnect + traffic recovery took %v, expected < 2s", elapsed)
	}
}

// halfOpenConn wraps a net.Conn so that when suppressClose is set, Close()
// detaches without sending TCP FIN to the server, faithfully simulating a
// blackholed half-open socket until cleanup closes the underlying descriptor.
type halfOpenConn struct {
	net.Conn
	suppressClose atomic.Bool
}

func (c *halfOpenConn) Close() error {
	if c.suppressClose.Load() {
		return nil
	}
	return c.Conn.Close()
}

func TestGateF3_L4_Blackhole_TakeoverSamePort(t *testing.T) {
	bundle, srvTLS := mustBundleAndTLS(t, "l4-blackhole")
	cliTLS := mustClientTLS(t, bundle, "l4-blackhole")

	srvOpts := mux.DefaultOptions()
	srvOpts.KeepAliveInterval = 2 * time.Second
	srvOpts.ConnectionWriteTimeout = 2 * time.Second

	srv := startE2EServer(t, server.Config{
		MetricsAddr: "127.0.0.1:0",
		TLSConfig:   srvTLS,
		MuxOptions:  srvOpts,
	})
	echoAddr := startTCPEchoServer(t)

	type trackedConn struct {
		raw net.Conn
		ho  *halfOpenConn
		fc  *faultnet.FaultConn
	}
	var (
		connMu  sync.Mutex
		tracked []trackedConn
	)
	t.Cleanup(func() {
		connMu.Lock()
		items := append([]trackedConn(nil), tracked...)
		connMu.Unlock()
		for _, tc := range items {
			_ = tc.raw.Close()
		}
	})

	dialCtx := func(ctx context.Context, network, addr string) (net.Conn, error) {
		raw, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		ho := &halfOpenConn{Conn: raw}
		fc := faultnet.New(ho)
		connMu.Lock()
		tracked = append(tracked, trackedConn{raw: raw, ho: ho, fc: fc})
		connMu.Unlock()
		return fc, nil
	}

	cliOpts := mux.DefaultOptions()
	cliOpts.KeepAliveInterval = 100 * time.Millisecond
	cliOpts.ConnectionWriteTimeout = 200 * time.Millisecond

	rc := startE2EClient(t, client.Config{
		ServerAddr:     srv.ControlAddr(),
		LocalAddr:      echoAddr,
		Mode:           "tcp",
		RemotePort:     0,
		TLSConfig:      cliTLS,
		MuxOptions:     cliOpts,
		DialContext:    dialCtx,
		InitialBackoff: 20 * time.Millisecond,
		MaxBackoff:     80 * time.Millisecond,
	})

	ev1 := waitForStatus(t, rc.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
		return ev.Status == client.StatusOnline
	})
	_, port1, err := net.SplitHostPort(ev1.AssignedEndpoint)
	if err != nil || port1 == "" {
		t.Fatalf("invalid initial AssignedEndpoint %q: %v", ev1.AssignedEndpoint, err)
	}
	assertTCPEcho(t, ev1.AssignedEndpoint, "before-blackhole")

	connMu.Lock()
	if len(tracked) == 0 {
		connMu.Unlock()
		t.Fatal("expected at least one tracked FaultConn")
	}
	first := tracked[0]
	connMu.Unlock()

	first.ho.suppressClose.Store(true)
	first.fc.SetBlackhole(true)

	ev2 := waitForStatus(t, rc.statusCh, 5*time.Second, func(ev client.StatusEvent) bool {
		return ev.Status == client.StatusTakeover && ev.Reconnects >= 1
	})
	if ev2.AssignedEndpoint != ev1.AssignedEndpoint {
		t.Fatalf("takeover endpoint changed: got %q, want %q", ev2.AssignedEndpoint, ev1.AssignedEndpoint)
	}
	_, port2, err := net.SplitHostPort(ev2.AssignedEndpoint)
	if err != nil || port2 != port1 {
		t.Fatalf("takeover port changed: got %q, want %q", port2, port1)
	}

	assertTCPEcho(t, ev2.AssignedEndpoint, "after-blackhole-takeover")

	httpClient := &http.Client{Timeout: 2 * time.Second}
	defer httpClient.CloseIdleConnections()

	mResp, err := httpClient.Get("http://" + srv.MetricsAddr() + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	mBody, readErr := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if readErr != nil {
		t.Fatalf("read /metrics: %v", readErr)
	}
	if !strings.Contains(string(mBody), "rift_takeovers_total 1") {
		t.Fatalf("expected rift_takeovers_total 1 in metrics:\n%s", string(mBody))
	}
}
