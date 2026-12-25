package client

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Jrgil20/rift/internal/inspector"
	"github.com/Jrgil20/rift/internal/proxy"
)

type teeReadCloser struct {
	r io.Reader
	c io.Closer
}

func newTeeReadCloser(rc io.ReadCloser, w io.Writer) *teeReadCloser {
	return &teeReadCloser{
		r: io.TeeReader(rc, w),
		c: rc,
	}
}

func (t *teeReadCloser) Read(p []byte) (int, error) {
	return t.r.Read(p)
}

func (t *teeReadCloser) Close() error {
	if t.c != nil {
		return t.c.Close()
	}
	return nil
}

type bufferedConn struct {
	*bufio.Reader
	net.Conn
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.Reader.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

const httpReadHeaderIdleTimeout = 90 * time.Second

func (c *Client) handleHTTPTap(ctx context.Context, stream net.Conn) {
	if ctx == nil {
		ctx = context.Background()
	}

	localConn, err := c.localDialer.DialContext(ctx, "tcp", c.cfg.LocalAddr)
	if err != nil {
		if ctx.Err() == nil {
			c.logger.Warn("dial local http target failed", "addr", c.cfg.LocalAddr, "error", err)
		}
		return
	}
	defer func() {
		_ = localConn.Close()
	}()

	done := make(chan struct{})
	var watchWG sync.WaitGroup
	if ctx.Done() != nil {
		watchWG.Add(1)
		go func() {
			defer watchWG.Done()
			select {
			case <-ctx.Done():
				now := time.Now()
				_ = stream.SetDeadline(now)
				_ = localConn.SetDeadline(now)
				_ = stream.Close()
				_ = localConn.Close()
			case <-done:
			}
		}()
	}
	defer func() {
		close(done)
		watchWG.Wait()
	}()

	streamBR := bufio.NewReader(stream)
	localBR := bufio.NewReader(localConn)

	for {
		_ = stream.SetReadDeadline(time.Now().Add(httpReadHeaderIdleTimeout))
		req, err := http.ReadRequest(streamBR)
		if err != nil {
			return
		}
		_ = stream.SetReadDeadline(time.Time{})

		keepAlive, upgraded := c.handleHTTPTransaction(ctx, req, streamBR, stream, localBR, localConn)
		if upgraded || !keepAlive {
			return
		}
	}
}

func (c *Client) handleHTTPTransaction(
	ctx context.Context,
	req *http.Request,
	streamBR *bufio.Reader,
	stream net.Conn,
	localBR *bufio.Reader,
	localConn net.Conn,
) (keepAlive bool, upgraded bool) {
	start := time.Now()
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	path := "/"
	if req.URL != nil {
		path = req.URL.RequestURI()
	}
	reqHeaders := c.captureHeaders(req.Header)

	// WebSocket / Upgrade bypass before buffering request body.
	if inspector.ShouldBypass(req.Header, nil) {
		c.emitInspectedEntry(inspector.Entry{
			Timestamp:  start,
			Method:     req.Method,
			Host:       host,
			Path:       path,
			ReqHeaders: reqHeaders,
			Bypassed:   true,
		})

		writeErr := req.Write(localConn)
		if req.Body != nil {
			_ = req.Body.Close()
		}
		if writeErr != nil {
			return false, true
		}

		_ = proxy.Bridge(ctx, &bufferedConn{Reader: streamBR, Conn: stream}, localConn)
		return false, true
	}

	reqBuf := inspector.NewBoundedBuffer(inspector.MaxBodyCapture)
	if req.Body != nil {
		req.Body = newTeeReadCloser(req.Body, reqBuf)
	}

	writeErr := req.Write(localConn)
	if req.Body != nil {
		_ = req.Body.Close()
	}
	if writeErr != nil {
		return false, false
	}

	resp, err := http.ReadResponse(localBR, req)
	if err != nil {
		return false, false
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	respHeaders := c.captureHeaders(resp.Header)

	// 101 Switching Protocols bypass: forward status + headers, then raw bridge.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		c.emitInspectedEntry(inspector.Entry{
			Timestamp:   start,
			Method:      req.Method,
			Host:        host,
			Path:        path,
			StatusCode:  resp.StatusCode,
			Duration:    time.Since(start),
			ReqHeaders:  reqHeaders,
			RespHeaders: respHeaders,
			Bypassed:    true,
		})

		_ = resp.Body.Close()
		resp.Body = http.NoBody
		if err := resp.Write(stream); err != nil {
			return false, true
		}

		_ = proxy.Bridge(ctx, &bufferedConn{Reader: streamBR, Conn: stream}, &bufferedConn{Reader: localBR, Conn: localConn})
		return false, true
	}

	// SSE (text/event-stream) bypass: stream directly without capturing body.
	if inspector.ShouldBypass(req.Header, resp.Header) {
		c.emitInspectedEntry(inspector.Entry{
			Timestamp:   start,
			Method:      req.Method,
			Host:        host,
			Path:        path,
			StatusCode:  resp.StatusCode,
			Duration:    time.Since(start),
			ReqHeaders:  reqHeaders,
			RespHeaders: respHeaders,
			Bypassed:    true,
		})

		if err := resp.Write(stream); err != nil {
			return false, false
		}
		return !req.Close && !resp.Close, false
	}

	respBuf := inspector.NewBoundedBuffer(inspector.MaxBodyCapture)
	if resp.Body != nil {
		resp.Body = newTeeReadCloser(resp.Body, respBuf)
	}

	if err := resp.Write(stream); err != nil {
		return false, false
	}

	c.emitInspectedEntry(inspector.Entry{
		Timestamp:     start,
		Method:        req.Method,
		Host:          host,
		Path:          path,
		StatusCode:    resp.StatusCode,
		Duration:      time.Since(start),
		BytesIn:       reqBuf.Written(),
		BytesOut:      respBuf.Written(),
		ReqHeaders:    reqHeaders,
		RespHeaders:   respHeaders,
		ReqBody:       reqBuf.Bytes(),
		RespBody:      respBuf.Bytes(),
		ReqTruncated:  reqBuf.Truncated(),
		RespTruncated: respBuf.Truncated(),
	})

	if req.Close || resp.Close {
		return false, false
	}
	return true, false
}

func (c *Client) captureHeaders(h http.Header) http.Header {
	capped := inspector.CapHeaders(h, inspector.MaxHeaderCapture)
	if c.cfg.DisableHeaderRedaction {
		return capped
	}
	return inspector.RedactHeaders(capped)
}

func (c *Client) emitInspectedEntry(entry inspector.Entry) {
	if c.cfg.Inspector != nil {
		c.cfg.Inspector.Emit(entry)
	}
}
