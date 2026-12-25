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
			pr.SetXForwarded()
		},
		Transport:     transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if onError != nil {
				onError(w, r, err)
				return
			}
			writeBadGatewayJSON(w)
		},
	}

	return rp, transport
}

func writeBadGatewayJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_ = json.NewEncoder(w).Encode(struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{
		Error:   "bad_gateway",
		Message: "upstream tunnel unavailable",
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
	if !IsValidSubdomain(sub) {
		return "", false
	}
	return sub, true
}

// IsValidSubdomain reports whether s consists of one or more dot-separated
// RFC 1123 lowercase DNS labels (1..63 bytes of [a-z0-9-], not starting or
// ending with '-') with a total length of at most 253 bytes.
func IsValidSubdomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
