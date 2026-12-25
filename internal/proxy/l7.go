package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
	"unicode"
)

// StreamOpener opens a stream connection to an upstream tunnel endpoint.
type StreamOpener func(ctx context.Context) (net.Conn, error)

// NewL7ReverseProxy builds an HTTP/1.1 + WebSocket + SSE reverse proxy backed by
// opener. The caller should call transport.CloseIdleConnections() when the
// underlying tunnel closes to release idle connection goroutines.
func NewL7ReverseProxy(opener StreamOpener, onError func(http.ResponseWriter, *http.Request, error)) (*httputil.ReverseProxy, *http.Transport) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if opener == nil {
				return nil, errors.New("proxy: nil stream opener")
			}
			return opener(ctx)
		},
		DisableKeepAlives: false,
		MaxIdleConns:      100,
		IdleConnTimeout:   90 * time.Second,
	}

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = "rift.internal"
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			if prior, ok := pr.In.Header["X-Forwarded-For"]; ok {
				pr.Out.Header["X-Forwarded-For"] = append([]string(nil), prior...)
			}
			pr.SetXForwarded()
		},
		Transport:     transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if onError != nil {
				onError(w, r, err)
				return
			}
			writeBadGatewayJSON(w, err)
		},
	}

	return rp, transport
}

func writeBadGatewayJSON(w http.ResponseWriter, err error) {
	msg := "bad gateway"
	if err != nil {
		msg = err.Error()
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{
		Error:   "bad_gateway",
		Message: msg,
	})
}

// ExtractSubdomain extracts the subdomain prefix from host relative to baseDomain.
// It strips any port, lowercases, and strips a trailing dot. If baseDomain is empty,
// it defaults to "localhost".
func ExtractSubdomain(host, baseDomain string) (string, bool) {
	if host == "" {
		return "", false
	}

	h := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		h = parsedHost
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))

	base := baseDomain
	if base == "" {
		base = "localhost"
	} else {
		if parsedBase, _, err := net.SplitHostPort(base); err == nil {
			base = parsedBase
		}
		base = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(base), "."))
	}
	if base == "" {
		return "", false
	}

	suffix := "." + base
	if !strings.HasSuffix(h, suffix) {
		return "", false
	}

	sub := strings.TrimSuffix(h, suffix)
	if !isValidSubdomainPrefix(sub) {
		return "", false
	}
	return sub, true
}

func isValidSubdomainPrefix(sub string) bool {
	if sub == "" {
		return false
	}
	for _, r := range sub {
		if unicode.IsSpace(r) || r == '/' || r == '\\' || r == ':' {
			return false
		}
	}
	labels := strings.Split(sub, ".")
	for _, label := range labels {
		if label == "" {
			return false
		}
	}
	return true
}
