package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

type closeWriter interface {
	CloseWrite() error
}

// Bridge copies data bidirectionally between a and b until both directions
// reach EOF, a non-benign I/O error occurs, or ctx is canceled.
// When one direction hits EOF, it propagates half-close via CloseWrite if the
// destination supports it. It always waits for both copy goroutines to exit
// before returning.
func Bridge(ctx context.Context, a, b net.Conn) error {
	if a == nil || b == nil {
		return errors.New("proxy: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if ctx.Err() != nil {
		teardownConns(a, b)
		return nil
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err == nil {
			if cw, ok := dst.(closeWriter); ok {
				_ = cw.CloseWrite()
			}
		}
		errCh <- err
	}

	go copyHalf(b, a)
	go copyHalf(a, b)

	var (
		firstErr  error
		teardown  bool
		completed int
	)
	ctxDone := ctx.Done()

	for completed < 2 {
		select {
		case err := <-errCh:
			completed++
			if err != nil {
				benign := isBenignCloseErr(err) || (teardown && errors.Is(err, os.ErrDeadlineExceeded))
				if !benign && firstErr == nil {
					firstErr = err
				}
				if !teardown {
					teardown = true
					teardownConns(a, b)
				}
			}
		case <-ctxDone:
			ctxDone = nil
			if !teardown {
				teardown = true
				teardownConns(a, b)
			}
		}
	}

	wg.Wait()
	return firstErr
}

func teardownConns(a, b net.Conn) {
	now := time.Now()
	_ = a.SetDeadline(now)
	_ = b.SetDeadline(now)
	_ = a.Close()
	_ = b.Close()
}

func isBenignCloseErr(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, io.ErrClosedPipe)
}
