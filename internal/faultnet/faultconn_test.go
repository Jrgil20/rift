package faultnet

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func TestFaultConn_Latency(t *testing.T) {
	c1, c2 := net.Pipe()
	fc := New(c1)
	defer func() {
		_ = fc.Close()
		_ = c2.Close()
	}()

	const (
		latency = 40 * time.Millisecond
		jitter  = 10 * time.Millisecond
	)
	fc.SetLatency(latency, jitter)

	errCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := c2.Read(buf)
			if err != nil {
				errCh <- err
				return
			}
			if _, err := c2.Write(buf[:n]); err != nil {
				errCh <- err
				return
			}
		}
	}()

	payload := []byte("ping")
	reply := make([]byte, len(payload))
	for i := range 5 {
		start := time.Now()
		if _, err := fc.Write(payload); err != nil {
			t.Fatalf("iter %d: Write failed: %v", i, err)
		}
		writeElapsed := time.Since(start)
		if writeElapsed < latency-jitter {
			t.Fatalf("iter %d: write elapsed %v < min %v", i, writeElapsed, latency-jitter)
		}
		if writeElapsed > latency+jitter+40*time.Millisecond {
			t.Fatalf("iter %d: write elapsed %v unexpectedly high", i, writeElapsed)
		}

		readStart := time.Now()
		if _, err := io.ReadFull(fc, reply); err != nil {
			t.Fatalf("iter %d: ReadFull failed: %v", i, err)
		}
		readElapsed := time.Since(readStart)
		if readElapsed < latency-jitter {
			t.Fatalf("iter %d: read elapsed %v < min %v", i, readElapsed, latency-jitter)
		}
		if !bytes.Equal(reply, payload) {
			t.Fatalf("iter %d: got %q, want %q", i, reply, payload)
		}
	}

	_ = fc.Close()
	_ = c2.Close()
	if err := <-errCh; err == nil {
		t.Fatal("expected peer read/write error on close")
	}
}

func TestFaultConn_BlackholeAndDeadlineCancellation(t *testing.T) {
	t.Run("deadline_expiration", func(t *testing.T) {
		c1, c2 := net.Pipe()
		fc := New(c1)
		defer func() {
			_ = fc.Close()
			_ = c2.Close()
		}()

		fc.SetBlackhole(true)

		if err := fc.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		start := time.Now()
		buf := make([]byte, 16)
		_, err := fc.Read(buf)
		elapsed := time.Since(start)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Read err = %v, want os.ErrDeadlineExceeded", err)
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("Read err = %v does not implement net.Error timeout", err)
		}
		if elapsed < 30*time.Millisecond || elapsed > 250*time.Millisecond {
			t.Fatalf("Read elapsed = %v, expected ~40ms", elapsed)
		}

		if err := fc.SetWriteDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		start = time.Now()
		_, err = fc.Write([]byte("hello"))
		elapsed = time.Since(start)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("Write err = %v, want os.ErrDeadlineExceeded", err)
		}
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("Write err = %v does not implement net.Error timeout", err)
		}
		if elapsed < 30*time.Millisecond || elapsed > 250*time.Millisecond {
			t.Fatalf("Write elapsed = %v, expected ~40ms", elapsed)
		}
	})

	t.Run("immediate_deadline_cancellation", func(t *testing.T) {
		c1, c2 := net.Pipe()
		fc := New(c1)
		defer func() {
			_ = fc.Close()
			_ = c2.Close()
		}()

		fc.SetBlackhole(true)
		if err := fc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}

		readErrCh := make(chan error, 1)
		writeErrCh := make(chan error, 1)

		go func() {
			_, err := fc.Read(make([]byte, 8))
			readErrCh <- err
		}()
		go func() {
			_, err := fc.Write([]byte("data"))
			writeErrCh <- err
		}()

		time.Sleep(15 * time.Millisecond)
		cancelStart := time.Now()
		if err := fc.SetDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatalf("SetDeadline cancel: %v", err)
		}

		for name, ch := range map[string]chan error{"Read": readErrCh, "Write": writeErrCh} {
			select {
			case err := <-ch:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("%s err = %v, want os.ErrDeadlineExceeded", name, err)
				}
				if time.Since(cancelStart) > 100*time.Millisecond {
					t.Fatalf("%s did not unblock immediately on deadline cancel", name)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("%s stayed blocked after deadline cancel", name)
			}
		}
	})

	t.Run("unblock_on_blackhole_disabled", func(t *testing.T) {
		c1, c2 := net.Pipe()
		fc := New(c1)
		defer func() {
			_ = fc.Close()
			_ = c2.Close()
		}()

		fc.SetBlackhole(true)

		writeDone := make(chan error, 1)
		readDone := make(chan []byte, 1)
		go func() {
			_, err := fc.Write([]byte("recovered"))
			writeDone <- err
		}()
		go func() {
			buf := make([]byte, 9)
			_, err := io.ReadFull(c2, buf)
			if err != nil {
				readDone <- nil
				return
			}
			readDone <- buf
		}()

		time.Sleep(15 * time.Millisecond)
		select {
		case err := <-writeDone:
			t.Fatalf("Write returned prematurely while blackholed: %v", err)
		default:
		}

		fc.SetBlackhole(false)

		select {
		case err := <-writeDone:
			if err != nil {
				t.Fatalf("Write after blackhole disabled: %v", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Write did not unblock after SetBlackhole(false)")
		}

		select {
		case got := <-readDone:
			if string(got) != "recovered" {
				t.Fatalf("peer got %q, want %q", got, "recovered")
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("peer Read did not complete")
		}
	})

	t.Run("unblock_on_close", func(t *testing.T) {
		c1, c2 := net.Pipe()
		fc := New(c1)
		defer func() {
			_ = c2.Close()
		}()

		fc.SetBlackhole(true)
		errCh := make(chan error, 1)
		go func() {
			_, err := fc.Read(make([]byte, 16))
			errCh <- err
		}()

		time.Sleep(15 * time.Millisecond)
		if err := fc.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		select {
		case err := <-errCh:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Read err = %v, want net.ErrClosed", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Read did not unblock on Close")
		}
	})
}

func TestFaultConn_ConcurrentAbruptReset(t *testing.T) {
	c1, c2 := net.Pipe()
	fc := New(c1)
	defer func() {
		_ = fc.Close()
		_ = c2.Close()
	}()

	const workers = 16
	started := make(chan struct{}, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			started <- struct{}{}
			if id%2 == 0 {
				_, err := fc.Read(make([]byte, 32))
				errs <- err
			} else {
				_, err := fc.Write([]byte("payload"))
				errs <- err
			}
		}(i)
	}

	for range workers {
		<-started
	}
	// Let workers enter Read/Write on underlying conn before injecting RST.
	time.Sleep(15 * time.Millisecond)

	start := time.Now()
	fc.SetAbruptReset(true)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("concurrent Read/Write did not unblock immediately after SetAbruptReset(true)")
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("abrupt reset took too long: %v", time.Since(start))
	}

	close(errs)
	for err := range errs {
		if !errors.Is(err, ErrAbruptReset) {
			t.Fatalf("got err = %v, want ErrAbruptReset", err)
		}
	}

	// Subsequent calls while abruptReset is active must fail immediately.
	if _, err := fc.Read(make([]byte, 8)); !errors.Is(err, ErrAbruptReset) {
		t.Fatalf("subsequent Read err = %v, want ErrAbruptReset", err)
	}
	if _, err := fc.Write([]byte("x")); !errors.Is(err, ErrAbruptReset) {
		t.Fatalf("subsequent Write err = %v, want ErrAbruptReset", err)
	}
}

func TestFaultConn_BandwidthLimit(t *testing.T) {
	c1, c2 := net.Pipe()
	fc := New(c1)
	defer func() {
		_ = fc.Close()
		_ = c2.Close()
	}()

	const (
		limitBytesPerSec = 50 * 1024 // 50 KB/s
		transferSize     = 25 * 1024 // 25 KB -> expected ~500ms
	)
	fc.SetBandwidthLimit(limitBytesPerSec)

	payload := bytes.Repeat([]byte("A"), transferSize)
	received := make([]byte, transferSize)
	readErrCh := make(chan error, 1)

	go func() {
		_, err := io.ReadFull(c2, received)
		readErrCh <- err
	}()

	start := time.Now()
	n, err := fc.Write(payload)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if n != transferSize {
		t.Fatalf("Write n = %d, want %d", n, transferSize)
	}
	if err := <-readErrCh; err != nil {
		t.Fatalf("peer ReadFull failed: %v", err)
	}
	if !bytes.Equal(received, payload) {
		t.Fatal("received payload mismatch")
	}
	if elapsed < 350*time.Millisecond {
		t.Fatalf("transfer finished too fast (%v) for %d B/s limit", elapsed, limitBytesPerSec)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("transfer took too long (%v)", elapsed)
	}

	// Disabling throttling (<= 0) should allow fast transfer.
	fc.SetBandwidthLimit(0)
	go func() {
		_, err := io.ReadFull(c2, received)
		readErrCh <- err
	}()
	start = time.Now()
	if _, err := fc.Write(payload); err != nil {
		t.Fatalf("unthrottled Write failed: %v", err)
	}
	unthrottledElapsed := time.Since(start)
	if err := <-readErrCh; err != nil {
		t.Fatalf("unthrottled peer ReadFull failed: %v", err)
	}
	if unthrottledElapsed > 150*time.Millisecond {
		t.Fatalf("unthrottled transfer too slow: %v", unthrottledElapsed)
	}

	// Throttled Write must also respect deadline expiration.
	fc.SetBandwidthLimit(1024) // 1 KB/s
	if err := fc.SetWriteDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	_, err = fc.Write(make([]byte, 4096))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("throttled Write with deadline err = %v, want os.ErrDeadlineExceeded", err)
	}

	// Read-side throttling should also throttle incoming transfers measurably.
	if err := fc.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatalf("clear write deadline: %v", err)
	}
	const (
		readLimit = 40 * 1024 // 40 KB/s
		readSize  = 16 * 1024 // 16 KB -> expected ~360-400ms
	)
	fc.SetBandwidthLimit(readLimit)
	writeErrCh := make(chan error, 1)
	go func() {
		_, werr := c2.Write(bytes.Repeat([]byte("B"), readSize))
		writeErrCh <- werr
	}()

	readBuf := make([]byte, readSize)
	start = time.Now()
	if _, err := io.ReadFull(fc, readBuf); err != nil {
		t.Fatalf("throttled ReadFull failed: %v", err)
	}
	readElapsed := time.Since(start)
	if err := <-writeErrCh; err != nil {
		t.Fatalf("peer Write failed: %v", err)
	}
	if readElapsed < 250*time.Millisecond {
		t.Fatalf("throttled Read finished too fast (%v) for %d B/s limit", readElapsed, readLimit)
	}
}

func TestFaultConn_CloseWrite(t *testing.T) {
	// Pipe does not support CloseWrite.
	p1, p2 := net.Pipe()
	fp := New(p1)
	if err := fp.CloseWrite(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("Pipe CloseWrite err = %v, want errors.ErrUnsupported", err)
	}
	_ = fp.Close()
	_ = p2.Close()

	// TCPConn supports half-close via CloseWrite.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	peerDone := make(chan error, 1)
	go func() {
		srv, err := ln.Accept()
		if err != nil {
			peerDone <- err
			return
		}
		defer func() { _ = srv.Close() }()
		if _, err := io.ReadAll(srv); err != nil {
			peerDone <- err
			return
		}
		_, err = srv.Write([]byte("half-close-ok"))
		peerDone <- err
	}()

	rawConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	fc := New(rawConn)
	defer func() { _ = fc.Close() }()

	if _, err := fc.Write([]byte("req")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := fc.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	resp, err := io.ReadAll(fc)
	if err != nil {
		t.Fatalf("ReadAll after CloseWrite: %v", err)
	}
	if string(resp) != "half-close-ok" {
		t.Fatalf("got %q, want %q", resp, "half-close-ok")
	}
	if err := <-peerDone; err != nil {
		t.Fatalf("peer error: %v", err)
	}
}
