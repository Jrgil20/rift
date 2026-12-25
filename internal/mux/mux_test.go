package mux

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

func TestDefaultOptionsAndNewConfig(t *testing.T) {
	opts := DefaultOptions()
	if opts.AcceptBacklog != 256 {
		t.Fatalf("AcceptBacklog = %d, want 256", opts.AcceptBacklog)
	}
	if opts.KeepAliveInterval != 5*time.Second {
		t.Fatalf("KeepAliveInterval = %v, want 5s", opts.KeepAliveInterval)
	}
	if opts.ConnectionWriteTimeout != 5*time.Second {
		t.Fatalf("ConnectionWriteTimeout = %v, want 5s", opts.ConnectionWriteTimeout)
	}
	if opts.MaxStreamWindowSize != 262144 {
		t.Fatalf("MaxStreamWindowSize = %d, want 262144", opts.MaxStreamWindowSize)
	}
	if opts.LogOutput != io.Discard {
		t.Fatalf("LogOutput = %v, want io.Discard", opts.LogOutput)
	}

	cfg := NewConfig(Options{})
	if err := yamux.VerifyConfig(cfg); err != nil {
		t.Fatalf("VerifyConfig(default) failed: %v", err)
	}
	if cfg.AcceptBacklog != 256 {
		t.Errorf("cfg.AcceptBacklog = %d, want 256", cfg.AcceptBacklog)
	}
	if !cfg.EnableKeepAlive {
		t.Errorf("cfg.EnableKeepAlive = false, want true")
	}
	if cfg.KeepAliveInterval != 5*time.Second {
		t.Errorf("cfg.KeepAliveInterval = %v, want 5s", cfg.KeepAliveInterval)
	}
	if cfg.ConnectionWriteTimeout != 5*time.Second {
		t.Errorf("cfg.ConnectionWriteTimeout = %v, want 5s", cfg.ConnectionWriteTimeout)
	}
	if cfg.MaxStreamWindowSize != 262144 {
		t.Errorf("cfg.MaxStreamWindowSize = %d, want 262144", cfg.MaxStreamWindowSize)
	}
	if cfg.LogOutput != io.Discard {
		t.Errorf("cfg.LogOutput = %v, want io.Discard", cfg.LogOutput)
	}

	var buf bytes.Buffer
	custom := NewConfig(Options{
		AcceptBacklog:          128,
		KeepAliveInterval:      100 * time.Millisecond,
		ConnectionWriteTimeout: 200 * time.Millisecond,
		MaxStreamWindowSize:    524288,
		LogOutput:              &buf,
	})
	if err := yamux.VerifyConfig(custom); err != nil {
		t.Fatalf("VerifyConfig(custom) failed: %v", err)
	}
	if custom.AcceptBacklog != 128 {
		t.Errorf("custom.AcceptBacklog = %d, want 128", custom.AcceptBacklog)
	}
	if !custom.EnableKeepAlive {
		t.Errorf("custom.EnableKeepAlive = false, want true")
	}
	if custom.KeepAliveInterval != 100*time.Millisecond {
		t.Errorf("custom.KeepAliveInterval = %v, want 100ms", custom.KeepAliveInterval)
	}
	if custom.ConnectionWriteTimeout != 200*time.Millisecond {
		t.Errorf("custom.ConnectionWriteTimeout = %v, want 200ms", custom.ConnectionWriteTimeout)
	}
	if custom.MaxStreamWindowSize != 524288 {
		t.Errorf("custom.MaxStreamWindowSize = %d, want 524288", custom.MaxStreamWindowSize)
	}
	if custom.LogOutput != &buf {
		t.Errorf("custom.LogOutput did not preserve custom writer")
	}
}

func TestNewClientServerValidation(t *testing.T) {
	if _, err := NewClient(nil, Options{}); err == nil {
		t.Fatal("NewClient(nil) succeeded, want error")
	}
	if _, err := NewServer(nil, Options{}); err == nil {
		t.Fatal("NewServer(nil) succeeded, want error")
	}

	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	if _, err := NewClient(c1, Options{AcceptBacklog: -1}); err == nil {
		t.Fatal("NewClient with negative AcceptBacklog succeeded, want error")
	}
	if _, err := NewServer(c2, Options{MaxStreamWindowSize: 1024}); err == nil {
		t.Fatal("NewServer with too-small MaxStreamWindowSize succeeded, want error")
	}
}

func dialLoopbackPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() {
		_ = ln.Close()
	}()

	type acceptResult struct {
		conn net.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := ln.Accept()
		accepted <- acceptResult{conn: conn, err: err}
	}()

	clientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout: %v", err)
	}

	res := <-accepted
	if res.err != nil {
		_ = clientConn.Close()
		t.Fatalf("ln.Accept: %v", res.err)
	}

	return clientConn, res.conn
}

func TestConcurrentBidirectionalStreams(t *testing.T) {
	clientConn, serverConn := dialLoopbackPair(t)

	clientSess, err := NewClient(clientConn, Options{})
	if err != nil {
		_ = clientConn.Close()
		_ = serverConn.Close()
		t.Fatalf("NewClient: %v", err)
	}
	serverSess, err := NewServer(serverConn, Options{})
	if err != nil {
		_ = clientSess.Close()
		_ = serverConn.Close()
		t.Fatalf("NewServer: %v", err)
	}

	const (
		streamsPerSide = 8
		payloadSize    = 64 * 1024
	)

	makePayload := func(seed byte) []byte {
		buf := make([]byte, payloadSize)
		for i := range buf {
			buf[i] = byte(int(seed) + i*31)
		}
		return buf
	}

	serveEcho := func(sess *yamux.Session, errCh chan<- error) {
		var wg sync.WaitGroup
		for {
			stream, err := sess.AcceptStream()
			if err != nil {
				wg.Wait()
				if !errors.Is(err, yamux.ErrSessionShutdown) && !errors.Is(err, io.EOF) {
					errCh <- err
				}
				return
			}
			wg.Add(1)
			go func(s *yamux.Stream) {
				defer wg.Done()
				defer func() {
					_ = s.Close()
				}()
				if _, err := io.Copy(s, s); err != nil {
					errCh <- err
				}
			}(stream)
		}
	}

	acceptErrs := make(chan error, 16)
	var acceptWG sync.WaitGroup
	acceptWG.Add(2)
	go func() {
		defer acceptWG.Done()
		serveEcho(serverSess, acceptErrs)
	}()
	go func() {
		defer acceptWG.Done()
		serveEcho(clientSess, acceptErrs)
	}()

	runStreams := func(name string, sess *yamux.Session, baseSeed byte) error {
		var wg sync.WaitGroup
		errCh := make(chan error, streamsPerSide)
		for i := 0; i < streamsPerSide; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				stream, err := sess.OpenStream()
				if err != nil {
					errCh <- fmt.Errorf("%s stream %d OpenStream: %w", name, idx, err)
					return
				}
				payload := makePayload(baseSeed + byte(idx))
				wantHash := sha256.Sum256(payload)

				writeErrCh := make(chan error, 1)
				go func() {
					_, wErr := stream.Write(payload)
					if closeErr := stream.Close(); wErr == nil && closeErr != nil {
						wErr = closeErr
					}
					writeErrCh <- wErr
				}()

				got, rErr := io.ReadAll(stream)
				if wErr := <-writeErrCh; wErr != nil {
					errCh <- fmt.Errorf("%s stream %d write/close: %w", name, idx, wErr)
					return
				}
				if rErr != nil {
					errCh <- fmt.Errorf("%s stream %d read: %w", name, idx, rErr)
					return
				}
				gotHash := sha256.Sum256(got)
				if gotHash != wantHash {
					errCh <- fmt.Errorf("%s stream %d sha256 mismatch: got %x, want %x", name, idx, gotHash, wantHash)
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				return err
			}
		}
		return nil
	}

	var dirWG sync.WaitGroup
	dirErrs := make(chan error, 2)
	dirWG.Add(2)
	go func() {
		defer dirWG.Done()
		dirErrs <- runStreams("client->server", clientSess, 0x10)
	}()
	go func() {
		defer dirWG.Done()
		dirErrs <- runStreams("server->client", serverSess, 0x80)
	}()
	dirWG.Wait()
	close(dirErrs)
	for err := range dirErrs {
		if err != nil {
			t.Fatal(err)
		}
	}

	if err := clientSess.Close(); err != nil {
		t.Fatalf("clientSess.Close: %v", err)
	}
	if err := serverSess.Close(); err != nil {
		t.Fatalf("serverSess.Close: %v", err)
	}
	acceptWG.Wait()
	close(acceptErrs)
	for err := range acceptErrs {
		if err != nil {
			t.Fatalf("echo handler error: %v", err)
		}
	}
}

func TestKeepAliveTimeoutDetection(t *testing.T) {
	clientConn, stalledPeerConn := dialLoopbackPair(t)
	defer func() {
		_ = stalledPeerConn.Close()
	}()

	// stalledPeerConn intentionally never reads or writes, simulating a silent/half-open peer.
	sess, err := NewClient(clientConn, Options{
		KeepAliveInterval:      100 * time.Millisecond,
		ConnectionWriteTimeout: 200 * time.Millisecond,
	})
	if err != nil {
		_ = clientConn.Close()
		t.Fatalf("NewClient: %v", err)
	}
	defer func() {
		_ = sess.Close()
	}()

	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()

	select {
	case <-sess.CloseChan():
	case <-timer.C:
		t.Fatal("timed out waiting for yamux session to close on keepalive timeout")
	}

	if !sess.IsClosed() {
		t.Fatal("sess.IsClosed() = false after CloseChan closed")
	}

	if _, err := sess.AcceptStream(); !errors.Is(err, yamux.ErrKeepAliveTimeout) {
		t.Fatalf("AcceptStream err = %v, want %v", err, yamux.ErrKeepAliveTimeout)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("sess.Close: %v", err)
	}
}
