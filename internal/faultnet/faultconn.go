package faultnet

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"sync"
	"time"
)

// ErrAbruptReset simulates a TCP RST ("connection reset by peer") injected by FaultConn.
var ErrAbruptReset = errors.New("connection reset by peer")

type timeoutError struct{}

func (timeoutError) Error() string   { return os.ErrDeadlineExceeded.Error() }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
func (timeoutError) Unwrap() error   { return os.ErrDeadlineExceeded }

type tokenBucket struct {
	rate      int64
	burst     float64
	tokens    float64
	lastCheck time.Time
}

func (tb *tokenBucket) setRate(bytesPerSec int64, now time.Time) {
	if bytesPerSec <= 0 {
		tb.rate = 0
		tb.burst = 0
		tb.tokens = 0
		tb.lastCheck = now
		return
	}
	burst := float64(bytesPerSec) / 10.0
	if burst < 1 {
		burst = 1
	}
	if burst > 64*1024 {
		burst = 64 * 1024
	}
	tb.rate = bytesPerSec
	tb.burst = burst
	tb.tokens = 0
	tb.lastCheck = now
}

func (tb *tokenBucket) advance(now time.Time) {
	if tb.rate <= 0 {
		return
	}
	if now.After(tb.lastCheck) {
		elapsed := now.Sub(tb.lastCheck).Seconds()
		tb.tokens += elapsed * float64(tb.rate)
		if tb.tokens > tb.burst {
			tb.tokens = tb.burst
		}
		tb.lastCheck = now
	}
}

func (tb *tokenBucket) reserveWrite(want int, now time.Time) (int, time.Duration) {
	tb.advance(now)
	if tb.rate <= 0 {
		return want, 0
	}
	if tb.tokens >= 1 {
		grant := int(tb.tokens)
		if grant > want {
			grant = want
		}
		tb.tokens -= float64(grant)
		return grant, 0
	}
	maxChunk := int(tb.burst)
	if maxChunk < 1 {
		maxChunk = 1
	}
	target := want
	if target > maxChunk {
		target = maxChunk
	}
	if target < 1 {
		target = 1
	}
	needed := float64(target) - tb.tokens
	wait := time.Duration(needed / float64(tb.rate) * float64(time.Second))
	if wait < time.Microsecond {
		wait = time.Microsecond
	}
	return 0, wait
}

func (tb *tokenBucket) reserveRead(maxLen int, now time.Time) (int, time.Duration) {
	tb.advance(now)
	if tb.rate <= 0 {
		return maxLen, 0
	}
	if tb.tokens < 0 {
		needed := -tb.tokens
		wait := time.Duration(needed / float64(tb.rate) * float64(time.Second))
		if wait < time.Microsecond {
			wait = time.Microsecond
		}
		return 0, wait
	}
	maxChunk := int(tb.burst)
	if maxChunk < 1 {
		maxChunk = 1
	}
	allow := maxLen
	if allow > maxChunk {
		allow = maxChunk
	}
	return allow, 0
}

func (tb *tokenBucket) consume(n int, now time.Time) {
	if tb.rate <= 0 || n <= 0 {
		return
	}
	tb.advance(now)
	tb.tokens -= float64(n)
}

// FaultConn wraps a net.Conn to deterministically inject latency/jitter,
// silent blackholes, abrupt connection resets, and bandwidth limits.
type FaultConn struct {
	net.Conn

	mu            sync.Mutex
	notifyCh      chan struct{}
	closed        bool
	latency       time.Duration
	jitter        time.Duration
	blackhole     bool
	abruptReset   bool
	readDeadline  time.Time
	writeDeadline time.Time
	interruptGen  uint64
	readBucket    tokenBucket
	writeBucket   tokenBucket
}

// New wraps conn in a FaultConn with no faults enabled.
func New(conn net.Conn) *FaultConn {
	return &FaultConn{
		Conn:     conn,
		notifyCh: make(chan struct{}),
	}
}

func (c *FaultConn) rotateNotifyLocked() {
	close(c.notifyCh)
	c.notifyCh = make(chan struct{})
}

// SetLatency configures artificial per-operation latency and symmetric jitter.
func (c *FaultConn) SetLatency(latency, jitter time.Duration) {
	c.mu.Lock()
	c.latency = latency
	c.jitter = jitter
	c.rotateNotifyLocked()
	c.mu.Unlock()
}

// SetBlackhole enables or disables silent blackhole mode.
// Disabling blackhole immediately wakes any blocked Read or Write calls.
func (c *FaultConn) SetBlackhole(enabled bool) {
	c.mu.Lock()
	if c.blackhole == enabled {
		c.mu.Unlock()
		return
	}
	c.blackhole = enabled
	c.rotateNotifyLocked()
	if enabled {
		c.interruptGen++
		_ = c.Conn.SetDeadline(time.Now())
	} else {
		_ = c.Conn.SetReadDeadline(c.readDeadline)
		_ = c.Conn.SetWriteDeadline(c.writeDeadline)
	}
	c.mu.Unlock()
}

// SetAbruptReset enables or disables abrupt RST simulation.
// Enabling it immediately wakes any blocked Read or Write calls with ErrAbruptReset.
func (c *FaultConn) SetAbruptReset(enabled bool) {
	c.mu.Lock()
	if c.abruptReset == enabled {
		c.mu.Unlock()
		return
	}
	c.abruptReset = enabled
	c.rotateNotifyLocked()
	if enabled {
		c.interruptGen++
		_ = c.Conn.SetDeadline(time.Now())
	} else {
		_ = c.Conn.SetReadDeadline(c.readDeadline)
		_ = c.Conn.SetWriteDeadline(c.writeDeadline)
	}
	c.mu.Unlock()
}

// SetBandwidthLimit configures a token-bucket rate limit in bytes per second.
// A value <= 0 disables bandwidth throttling.
func (c *FaultConn) SetBandwidthLimit(bytesPerSec int64) {
	c.mu.Lock()
	now := time.Now()
	c.readBucket.setRate(bytesPerSec, now)
	c.writeBucket.setRate(bytesPerSec, now)
	c.rotateNotifyLocked()
	c.mu.Unlock()
}

// SetDeadline sets both read and write deadlines and wakes blocked waiters.
func (c *FaultConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.rotateNotifyLocked()
	err := c.Conn.SetDeadline(t)
	c.mu.Unlock()
	return err
}

// SetReadDeadline sets the read deadline and wakes blocked read waiters.
func (c *FaultConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.rotateNotifyLocked()
	err := c.Conn.SetReadDeadline(t)
	c.mu.Unlock()
	return err
}

// SetWriteDeadline sets the write deadline and wakes blocked write waiters.
func (c *FaultConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.rotateNotifyLocked()
	err := c.Conn.SetWriteDeadline(t)
	c.mu.Unlock()
	return err
}

// Close unblocks all waiting Read/Write operations and closes the underlying connection.
func (c *FaultConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.rotateNotifyLocked()
	}
	c.mu.Unlock()
	return c.Conn.Close()
}

// CloseWrite shuts down the writing side of the underlying connection if supported.
func (c *FaultConn) CloseWrite() error {
	c.mu.Lock()
	reset := c.abruptReset
	closed := c.closed
	c.mu.Unlock()
	if reset {
		return ErrAbruptReset
	}
	if closed {
		return net.ErrClosed
	}
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return fmt.Errorf("faultnet: CloseWrite: %w", errors.ErrUnsupported)
}

// Read implements net.Conn.Read with fault injection.
func (c *FaultConn) Read(b []byte) (int, error) {
	latency, jitter, err := c.waitPreOp(true)
	if err != nil {
		return 0, err
	}
	if err := c.waitLatency(true, latency, jitter); err != nil {
		return 0, err
	}

	for {
		c.mu.Lock()
		if c.abruptReset {
			c.mu.Unlock()
			return 0, ErrAbruptReset
		}
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		deadline := c.readDeadline
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			c.mu.Unlock()
			return 0, timeoutError{}
		}
		if c.blackhole {
			notify := c.notifyCh
			c.mu.Unlock()
			waitUntil(notify, deadline)
			continue
		}
		allow, waitDur := c.readBucket.reserveRead(len(b), time.Now())
		if waitDur > 0 {
			notify := c.notifyCh
			c.mu.Unlock()
			target := minTime(time.Now().Add(waitDur), deadline)
			waitUntil(notify, target)
			continue
		}
		gen := c.interruptGen
		c.mu.Unlock()

		buf := b
		if allow < len(b) {
			buf = b[:allow]
		}
		n, err := c.Conn.Read(buf)

		c.mu.Lock()
		if n > 0 {
			c.readBucket.consume(n, time.Now())
		}
		if err != nil {
			if c.abruptReset {
				c.mu.Unlock()
				return n, ErrAbruptReset
			}
			if c.closed && n == 0 {
				c.mu.Unlock()
				return 0, net.ErrClosed
			}
			if c.interruptGen != gen && n == 0 && isTimeoutError(err) {
				if !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline) {
					c.mu.Unlock()
					return 0, timeoutError{}
				}
				c.mu.Unlock()
				continue
			}
		}
		c.mu.Unlock()
		return n, err
	}
}

// Write implements net.Conn.Write with fault injection.
func (c *FaultConn) Write(b []byte) (int, error) {
	latency, jitter, err := c.waitPreOp(false)
	if err != nil {
		return 0, err
	}
	if err := c.waitLatency(false, latency, jitter); err != nil {
		return 0, err
	}

	if len(b) == 0 {
		return c.writeZero()
	}

	total := 0
	for total < len(b) {
		c.mu.Lock()
		if c.abruptReset {
			c.mu.Unlock()
			return total, ErrAbruptReset
		}
		if c.closed {
			c.mu.Unlock()
			return total, net.ErrClosed
		}
		deadline := c.writeDeadline
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			c.mu.Unlock()
			return total, timeoutError{}
		}
		if c.blackhole {
			notify := c.notifyCh
			c.mu.Unlock()
			waitUntil(notify, deadline)
			continue
		}
		grant, waitDur := c.writeBucket.reserveWrite(len(b)-total, time.Now())
		if waitDur > 0 {
			notify := c.notifyCh
			c.mu.Unlock()
			target := minTime(time.Now().Add(waitDur), deadline)
			waitUntil(notify, target)
			continue
		}
		gen := c.interruptGen
		c.mu.Unlock()

		chunk := b[total : total+grant]
		n, err := c.Conn.Write(chunk)
		total += n
		if err != nil {
			c.mu.Lock()
			if c.abruptReset {
				c.mu.Unlock()
				return total, ErrAbruptReset
			}
			if c.closed && n == 0 {
				c.mu.Unlock()
				return total, net.ErrClosed
			}
			if c.interruptGen != gen && n == 0 && isTimeoutError(err) {
				if !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline) {
					c.mu.Unlock()
					return total, timeoutError{}
				}
				c.mu.Unlock()
				continue
			}
			c.mu.Unlock()
			return total, err
		}
		if n < len(chunk) {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (c *FaultConn) writeZero() (int, error) {
	for {
		c.mu.Lock()
		if c.abruptReset {
			c.mu.Unlock()
			return 0, ErrAbruptReset
		}
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		deadline := c.writeDeadline
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			c.mu.Unlock()
			return 0, timeoutError{}
		}
		if c.blackhole {
			notify := c.notifyCh
			c.mu.Unlock()
			waitUntil(notify, deadline)
			continue
		}
		gen := c.interruptGen
		c.mu.Unlock()

		n, err := c.Conn.Write(nil)
		if err != nil {
			c.mu.Lock()
			if c.abruptReset {
				c.mu.Unlock()
				return n, ErrAbruptReset
			}
			if c.closed && n == 0 {
				c.mu.Unlock()
				return 0, net.ErrClosed
			}
			if c.interruptGen != gen && n == 0 && isTimeoutError(err) {
				if !c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline) {
					c.mu.Unlock()
					return 0, timeoutError{}
				}
				c.mu.Unlock()
				continue
			}
			c.mu.Unlock()
		}
		return n, err
	}
}

func (c *FaultConn) waitPreOp(isRead bool) (time.Duration, time.Duration, error) {
	for {
		c.mu.Lock()
		if c.abruptReset {
			c.mu.Unlock()
			return 0, 0, ErrAbruptReset
		}
		if c.closed {
			c.mu.Unlock()
			return 0, 0, net.ErrClosed
		}
		deadline := c.deadlineLocked(isRead)
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			c.mu.Unlock()
			return 0, 0, timeoutError{}
		}
		if c.blackhole {
			notify := c.notifyCh
			c.mu.Unlock()
			waitUntil(notify, deadline)
			continue
		}
		latency := c.latency
		jitter := c.jitter
		c.mu.Unlock()
		return latency, jitter, nil
	}
}

func (c *FaultConn) waitLatency(isRead bool, latency, jitter time.Duration) error {
	delay := computeDelay(latency, jitter)
	if delay <= 0 {
		return nil
	}
	target := time.Now().Add(delay)
	for {
		c.mu.Lock()
		if c.abruptReset {
			c.mu.Unlock()
			return ErrAbruptReset
		}
		if c.closed {
			c.mu.Unlock()
			return net.ErrClosed
		}
		deadline := c.deadlineLocked(isRead)
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			c.mu.Unlock()
			return timeoutError{}
		}
		if c.blackhole {
			notify := c.notifyCh
			c.mu.Unlock()
			waitUntil(notify, deadline)
			continue
		}
		if !time.Now().Before(target) {
			c.mu.Unlock()
			return nil
		}
		notify := c.notifyCh
		c.mu.Unlock()
		waitUntil(notify, minTime(target, deadline))
	}
}

func (c *FaultConn) deadlineLocked(isRead bool) time.Time {
	if isRead {
		return c.readDeadline
	}
	return c.writeDeadline
}

func computeDelay(latency, jitter time.Duration) time.Duration {
	if latency <= 0 && jitter <= 0 {
		return 0
	}
	if jitter <= 0 {
		return latency
	}
	// Uniform random offset in [-jitter, +jitter].
	offset := time.Duration(rand.Int64N(2*int64(jitter)+1)) - jitter
	delay := latency + offset
	if delay < 0 {
		return 0
	}
	return delay
}

func waitUntil(notify <-chan struct{}, target time.Time) {
	if target.IsZero() {
		<-notify
		return
	}
	d := time.Until(target)
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-notify:
	case <-timer.C:
	}
}

func minTime(a, b time.Time) time.Time {
	if b.IsZero() {
		return a
	}
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

func isTimeoutError(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
