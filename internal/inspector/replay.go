package inspector

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailers":            {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
	"Content-Length":      {},
}

// Replay re-executes a captured HTTP Entry against localAddr using a bounded
// timeout, records the result (with Replayed=true) into insp if non-nil, and
// returns the replayed Entry.
func Replay(ctx context.Context, localAddr string, entry Entry, insp *Inspector) (Entry, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	targetURL, normalizedPath, err := buildReplayURL(localAddr, entry.Path)
	if err != nil {
		return Entry{}, err
	}

	method := entry.Method
	if method == "" {
		method = http.MethodGet
	}

	var bodyReader io.Reader
	if len(entry.ReqBody) > 0 {
		bodyReader = bytes.NewReader(entry.ReqBody)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return Entry{}, fmt.Errorf("inspector: build replay request: %w", err)
	}

	copyReplayHeaders(req.Header, entry.ReqHeaders)
	if entry.Host != "" {
		req.Host = entry.Host
	}

	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableKeepAlives:     true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   DefaultReplayTimeout,
		Transport: tr,
	}

	start := time.Now()
	resp, err := client.Do(req) // #nosec G107 -- replay intentionally targets caller-supplied local service address
	if err != nil {
		return Entry{}, fmt.Errorf("inspector: execute replay request: %w", err)
	}

	bypassed := ShouldBypass(req.Header, resp.Header)
	respBuf := NewBoundedBuffer(MaxBodyCapture)
	var bytesOut int64
	if bypassed {
		n, copyErr := io.Copy(io.Discard, resp.Body)
		bytesOut = n
		if closeErr := resp.Body.Close(); closeErr != nil && copyErr == nil {
			return Entry{}, fmt.Errorf("inspector: close replay response body: %w", closeErr)
		}
		if copyErr != nil {
			return Entry{}, fmt.Errorf("inspector: drain replay response body: %w", copyErr)
		}
	} else {
		_, copyErr := io.Copy(respBuf, resp.Body)
		bytesOut = respBuf.Written()
		if closeErr := resp.Body.Close(); closeErr != nil && copyErr == nil {
			return Entry{}, fmt.Errorf("inspector: close replay response body: %w", closeErr)
		}
		if copyErr != nil {
			return Entry{}, fmt.Errorf("inspector: read replay response body: %w", copyErr)
		}
	}

	duration := time.Since(start)

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}

	var reqBodyCopy []byte
	if len(entry.ReqBody) > 0 {
		reqBodyCopy = make([]byte, len(entry.ReqBody))
		copy(reqBodyCopy, entry.ReqBody)
	}

	replayed := Entry{
		Timestamp:     start,
		Method:        method,
		Host:          host,
		Path:          normalizedPath,
		StatusCode:    resp.StatusCode,
		Duration:      duration,
		BytesIn:       int64(len(entry.ReqBody)),
		BytesOut:      bytesOut,
		ReqHeaders:    req.Header.Clone(),
		RespHeaders:   resp.Header.Clone(),
		ReqBody:       reqBodyCopy,
		RespBody:      respBuf.Bytes(),
		ReqTruncated:  entry.ReqTruncated,
		RespTruncated: respBuf.Truncated(),
		Replayed:      true,
		Bypassed:      bypassed,
	}

	if insp != nil {
		insp.Emit(replayed)
	}

	return replayed, nil
}

func buildReplayURL(localAddr, rawPath string) (string, string, error) {
	addr := strings.TrimSpace(localAddr)
	if addr == "" {
		return "", "", fmt.Errorf("inspector: replay local address is empty")
	}
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		addr = "http://" + addr
	}
	addr = strings.TrimRight(addr, "/")

	path := rawPath
	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	parsed, err := url.Parse(addr + path)
	if err != nil {
		return "", "", fmt.Errorf("inspector: parse replay URL: %w", err)
	}
	if parsed.Host == "" {
		return "", "", fmt.Errorf("inspector: invalid replay local address %q", localAddr)
	}

	return parsed.String(), path, nil
}

func copyReplayHeaders(dst, src http.Header) {
	if len(src) == 0 {
		return
	}

	dynamicSkip := make(map[string]struct{})
	for k, vals := range src {
		if !strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vals {
			for _, token := range strings.Split(v, ",") {
				if trimmed := strings.TrimSpace(token); trimmed != "" {
					dynamicSkip[http.CanonicalHeaderKey(trimmed)] = struct{}{}
				}
			}
		}
	}

	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, skip := hopByHopHeaders[ck]; skip {
			continue
		}
		if _, skip := dynamicSkip[ck]; skip {
			continue
		}
		for _, v := range vals {
			dst.Add(ck, v)
		}
	}
}
