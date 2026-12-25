package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/Jrgil20/rift/internal/inspector"
	"github.com/Jrgil20/rift/internal/mux"
	"github.com/Jrgil20/rift/internal/protocol"
	"github.com/Jrgil20/rift/internal/proxy"
)

const (
	defaultInitialBackoff = 50 * time.Millisecond
	defaultMaxBackoff     = 2 * time.Second
	defaultDialTimeout    = 5 * time.Second
	registerTimeout       = 10 * time.Second
	shutdownWriteTimeout  = 150 * time.Millisecond
	clientVersion         = "1.0"
)

// DialFunc dials the underlying network transport before TLS and yamux setup.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Status represents the lifecycle state of the tunnel client.
type Status string

const (
	StatusOnline       Status = "ONLINE"
	StatusReconnecting Status = "RECONNECTING"
	StatusTakeover     Status = "TAKEOVER"
	StatusDisconnected Status = "DISCONNECTED"
)

// StatusEvent describes a client state transition delivered via Config.OnStatus.
type StatusEvent struct {
	Status           Status
	AssignedEndpoint string
	SessionID        string
	Reconnects       int
	ActiveSockets    int
	Err              error
}

// Config configures a rift tunnel Client.
type Config struct {
	ServerAddr             string
	LocalAddr              string
	Mode                   string // "tcp" or "http"
	Subdomain              string // for "http"
	RemotePort             int    // for "tcp"; 0 = ephemeral
	TLSConfig              *tls.Config
	MuxOptions             mux.Options
	DialContext            DialFunc
	Inspector              *inspector.Inspector
	DisableHeaderRedaction bool
	OnStatus               func(StatusEvent)
	InitialBackoff         time.Duration
	MaxBackoff             time.Duration
	MetricsAddr            string
	Logger                 *slog.Logger
}

// Client manages the mTLS + yamux control session, reconnection loop,
// and L4/L7 data stream forwarding to LocalAddr.
type Client struct {
	cfg         Config
	tlsCfg      *tls.Config
	dialCtx     DialFunc
	localDialer *net.Dialer
	logger      *slog.Logger

	mu               sync.RWMutex
	assignedEndpoint string
	sessionID        string
	reconnects       int
	remotePort       int

	activeSockets atomic.Int64
}

// New validates cfg, applies defaults, and constructs a Client.
func New(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.ServerAddr) == "" {
		return nil, errors.New("client: server address is required")
	}
	if strings.TrimSpace(cfg.LocalAddr) == "" {
		return nil, errors.New("client: local address is required")
	}
	switch cfg.Mode {
	case "tcp":
		if cfg.RemotePort < 0 || cfg.RemotePort > 65535 {
			return nil, fmt.Errorf("client: invalid remote port %d", cfg.RemotePort)
		}
	case "http":
		if strings.TrimSpace(cfg.Subdomain) == "" {
			return nil, errors.New("client: subdomain is required for http mode")
		}
	default:
		return nil, fmt.Errorf("client: unsupported mode %q", cfg.Mode)
	}
	if cfg.TLSConfig == nil {
		return nil, errors.New("client: TLS config is required")
	}

	if cfg.DialContext == nil {
		cfg.DialContext = (&net.Dialer{Timeout: defaultDialTimeout}).DialContext
	}
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = defaultInitialBackoff
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = defaultMaxBackoff
	}
	if cfg.MaxBackoff < cfg.InitialBackoff {
		cfg.MaxBackoff = cfg.InitialBackoff
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	return &Client{
		cfg:         cfg,
		tlsCfg:      cfg.TLSConfig.Clone(),
		dialCtx:     cfg.DialContext,
		localDialer: &net.Dialer{Timeout: defaultDialTimeout},
		logger:      cfg.Logger,
		remotePort:  cfg.RemotePort,
	}, nil
}

// Run executes the client connection and reconnection loop until ctx is canceled
// or a permanent registration error is returned by the server.
func (c *Client) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	stopMetrics, err := c.startMetricsServer()
	if err != nil {
		return err
	}
	defer stopMetrics()

	attempt := 0
	for ctx.Err() == nil {
		permErr, sessionErr := c.runSession(ctx)
		if permErr != nil {
			c.emitStatus(StatusEvent{
				Status:           StatusDisconnected,
				AssignedEndpoint: c.AssignedEndpoint(),
				SessionID:        c.sessionIDSnapshot(),
				Reconnects:       c.ReconnectCount(),
				ActiveSockets:    int(c.activeSockets.Load()),
				Err:              permErr,
			})
			return permErr
		}
		if ctx.Err() != nil {
			break
		}

		// Session connected and ran cleanly before dropping; reset attempt counter.
		if sessionErr == nil {
			attempt = 0
		}

		reconnects := c.incReconnects()
		c.emitStatus(StatusEvent{
			Status:           StatusReconnecting,
			AssignedEndpoint: c.AssignedEndpoint(),
			SessionID:        c.sessionIDSnapshot(),
			Reconnects:       reconnects,
			ActiveSockets:    int(c.activeSockets.Load()),
			Err:              sessionErr,
		})

		sleepDur := calculateBackoff(attempt, c.cfg.InitialBackoff, c.cfg.MaxBackoff)
		attempt++

		if !sleepWithContext(ctx, sleepDur) {
			break
		}
	}

	c.emitStatus(StatusEvent{
		Status:           StatusDisconnected,
		AssignedEndpoint: c.AssignedEndpoint(),
		SessionID:        c.sessionIDSnapshot(),
		Reconnects:       c.ReconnectCount(),
		ActiveSockets:    int(c.activeSockets.Load()),
	})
	return nil
}

func (c *Client) runSession(ctx context.Context) (permErr error, retryErr error) {
	rawConn, err := c.dialCtx(ctx, "tcp", c.cfg.ServerAddr)
	if err != nil {
		return nil, fmt.Errorf("client: dial control server: %w", err)
	}

	tlsConn := tls.Client(rawConn, c.tlsCfg.Clone())
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("client: mTLS handshake: %w", err)
	}

	session, err := mux.NewClient(tlsConn, c.cfg.MuxOptions)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	var (
		sessionWG   sync.WaitGroup
		ctrlWriteMu sync.Mutex
		ctrlStream  *yamux.Stream
		registered  bool
	)

	sessionWG.Add(1)
	go func() {
		defer sessionWG.Done()
		<-sessionCtx.Done()

		if ctx.Err() != nil {
			ctrlWriteMu.Lock()
			st := ctrlStream
			isReg := registered
			if st != nil && isReg {
				_ = st.SetWriteDeadline(time.Now().Add(shutdownWriteTimeout))
				_ = protocol.WriteFrame(st, protocol.MsgShutdownNotice, protocol.ShutdownNotice{
					Reason: "client shutdown",
				})
			}
			ctrlWriteMu.Unlock()
		}
		_ = session.Close()
	}()

	defer func() {
		sessionCancel()
		_ = session.Close()
		sessionWG.Wait()
	}()

	st, err := session.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("client: open control stream: %w", err)
	}

	ctrlWriteMu.Lock()
	ctrlStream = st
	ctrlWriteMu.Unlock()

	if err := st.SetDeadline(time.Now().Add(registerTimeout)); err != nil {
		return nil, fmt.Errorf("client: set registration deadline: %w", err)
	}

	req := protocol.RegisterReq{
		Mode:          c.cfg.Mode,
		Subdomain:     c.cfg.Subdomain,
		RemotePort:    c.currentRemotePort(),
		ClientVersion: clientVersion,
	}

	ctrlWriteMu.Lock()
	writeErr := protocol.WriteFrame(st, protocol.MsgRegisterReq, req)
	ctrlWriteMu.Unlock()
	if writeErr != nil {
		return nil, fmt.Errorf("client: send register request: %w", writeErr)
	}

	msgType, payload, err := protocol.ReadFrame(st)
	if err != nil {
		return nil, fmt.Errorf("client: read register response: %w", err)
	}
	if err := st.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("client: clear registration deadline: %w", err)
	}
	if msgType != protocol.MsgRegisterResp {
		return nil, fmt.Errorf("client: unexpected control message 0x%02x during registration", msgType)
	}

	resp, err := protocol.Decode[protocol.RegisterResp](payload)
	if err != nil {
		return nil, fmt.Errorf("client: decode register response: %w", err)
	}

	if !resp.OK {
		regErr := fmt.Errorf("client: registration rejected (%s): %s", resp.ErrorCode, resp.ErrorMsg)
		switch resp.ErrorCode {
		case protocol.ErrCodeUnauthorized, protocol.ErrCodeInvalidRequest, protocol.ErrCodeMaxTunnels:
			return regErr, nil
		case protocol.ErrCodeResourceInUse:
			c.logger.Warn("registration resource in use; retrying", "error_code", resp.ErrorCode, "error_msg", resp.ErrorMsg)
			return nil, regErr
		default:
			c.logger.Warn("registration failed; retrying", "error_code", resp.ErrorCode, "error_msg", resp.ErrorMsg)
			return nil, regErr
		}
	}

	ctrlWriteMu.Lock()
	registered = true
	ctrlWriteMu.Unlock()

	c.recordRegistration(resp)

	status := StatusOnline
	if resp.Takeover {
		status = StatusTakeover
	}
	c.emitStatus(StatusEvent{
		Status:           status,
		AssignedEndpoint: resp.AssignedEndpoint,
		SessionID:        resp.SessionID,
		Reconnects:       c.ReconnectCount(),
		ActiveSockets:    int(c.activeSockets.Load()),
	})

	sessionWG.Add(1)
	go func() {
		defer sessionWG.Done()
		c.runControlReader(sessionCtx, sessionCancel, session, st, &ctrlWriteMu)
	}()

	for {
		stream, err := session.AcceptStream()
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil
			}
			return nil, fmt.Errorf("client: accept data stream: %w", err)
		}

		sessionWG.Add(1)
		c.activeSockets.Add(1)
		go func(s net.Conn) {
			defer sessionWG.Done()
			defer c.activeSockets.Add(-1)
			c.handleStream(sessionCtx, s)
		}(stream)
	}
}

func (c *Client) runControlReader(
	sessionCtx context.Context,
	sessionCancel context.CancelFunc,
	session *yamux.Session,
	ctrlStream *yamux.Stream,
	ctrlWriteMu *sync.Mutex,
) {
	defer func() {
		sessionCancel()
		_ = session.Close()
	}()

	for {
		msgType, payload, err := protocol.ReadFrame(ctrlStream)
		if err != nil {
			if sessionCtx.Err() == nil {
				c.logger.Debug("control stream read ended", "error", err)
			}
			return
		}

		switch msgType {
		case protocol.MsgPing:
			ping, err := protocol.Decode[protocol.Ping](payload)
			if err != nil {
				c.logger.Warn("invalid control ping payload", "error", err)
				return
			}
			ctrlWriteMu.Lock()
			_ = ctrlStream.SetWriteDeadline(time.Now().Add(shutdownWriteTimeout))
			err = protocol.WriteFrame(ctrlStream, protocol.MsgPong, protocol.Pong(ping))
			_ = ctrlStream.SetWriteDeadline(time.Time{})
			ctrlWriteMu.Unlock()
			if err != nil {
				if sessionCtx.Err() == nil {
					c.logger.Warn("failed to write control pong", "error", err)
				}
				return
			}
		case protocol.MsgShutdownNotice:
			notice, err := protocol.Decode[protocol.ShutdownNotice](payload)
			if err == nil {
				c.logger.Info("received server shutdown notice", "reason", notice.Reason)
			}
			return
		default:
			c.logger.Warn("ignoring unexpected control frame", "msg_type", msgType)
		}
	}
}

func (c *Client) handleStream(ctx context.Context, stream net.Conn) {
	defer func() {
		_ = stream.Close()
	}()

	if c.cfg.Mode == "http" && c.cfg.Inspector != nil {
		c.handleHTTPTap(ctx, stream)
		return
	}

	localConn, err := c.localDialer.DialContext(ctx, "tcp", c.cfg.LocalAddr)
	if err != nil {
		if ctx.Err() == nil {
			c.logger.Warn("dial local target failed", "addr", c.cfg.LocalAddr, "error", err)
		}
		return
	}
	defer func() {
		_ = localConn.Close()
	}()

	if err := proxy.Bridge(ctx, stream, localConn); err != nil && ctx.Err() == nil {
		c.logger.Debug("stream bridge ended with error", "error", err)
	}
}

func (c *Client) startMetricsServer() (func(), error) {
	if strings.TrimSpace(c.cfg.MetricsAddr) == "" {
		return func() {}, nil
	}

	ln, err := net.Listen("tcp", c.cfg.MetricsAddr)
	if err != nil {
		return nil, fmt.Errorf("client: listen metrics %q: %w", c.cfg.MetricsAddr, err)
	}

	muxRouter := http.NewServeMux()
	muxRouter.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		reconnects := c.ReconnectCount()
		active := c.activeSockets.Load()
		var dropped uint64
		if c.cfg.Inspector != nil {
			dropped = c.cfg.Inspector.DroppedEvents()
		}
		_, _ = fmt.Fprintf(
			w,
			"# TYPE rift_client_reconnects_total counter\n"+
				"rift_client_reconnects_total %d\n"+
				"# TYPE rift_client_active_sockets gauge\n"+
				"rift_client_active_sockets %d\n"+
				"# TYPE rift_client_dropped_events_total counter\n"+
				"rift_client_dropped_events_total %d\n",
			reconnects,
			active,
			dropped,
		)
	})

	srv := &http.Server{
		Handler:           muxRouter,
		ReadHeaderTimeout: 5 * time.Second,
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			c.logger.Warn("metrics server error", "error", err)
		}
	}()

	return func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		wg.Wait()
	}, nil
}

// AssignedEndpoint returns the latest public endpoint assigned by the server.
func (c *Client) AssignedEndpoint() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.assignedEndpoint
}

// ReconnectCount returns the total number of reconnection cycles performed.
func (c *Client) ReconnectCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.reconnects
}

// Replay re-executes a captured HTTP Entry against Config.LocalAddr.
func (c *Client) Replay(ctx context.Context, entry inspector.Entry) (inspector.Entry, error) {
	return inspector.Replay(ctx, c.cfg.LocalAddr, entry, c.cfg.Inspector)
}

func (c *Client) sessionIDSnapshot() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessionID
}

func (c *Client) currentRemotePort() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.remotePort
}

func (c *Client) incReconnects() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reconnects++
	return c.reconnects
}

func (c *Client) recordRegistration(resp protocol.RegisterResp) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.assignedEndpoint = resp.AssignedEndpoint
	c.sessionID = resp.SessionID

	if c.cfg.Mode == "tcp" && c.remotePort == 0 && resp.AssignedEndpoint != "" {
		if _, portStr, err := net.SplitHostPort(resp.AssignedEndpoint); err == nil {
			if port, convErr := strconv.Atoi(portStr); convErr == nil && port > 0 && port <= 65535 {
				c.remotePort = port
			}
		}
	}
}

func (c *Client) emitStatus(ev StatusEvent) {
	if c.cfg.OnStatus != nil {
		c.cfg.OnStatus(ev)
	}
}

// calculateBackoff computes an exponential backoff with positive jitter clamped
// strictly within [initial, maxBackoff].
func calculateBackoff(attempt int, initial, maxBackoff time.Duration) time.Duration {
	if initial <= 0 {
		initial = defaultInitialBackoff
	}
	if maxBackoff < initial {
		maxBackoff = initial
	}
	if attempt < 0 {
		attempt = 0
	}

	base := initial
	for i := 0; i < attempt; i++ {
		if base >= maxBackoff {
			base = maxBackoff
			break
		}
		if base > maxBackoff/2 {
			base = maxBackoff
			break
		}
		base *= 2
	}

	headroom := maxBackoff - base
	if headroom <= 0 {
		return maxBackoff
	}

	// Add up to 25% of base as positive jitter, capped by headroom so the
	// returned duration always stays within [initial, maxBackoff].
	maxJitter := base / 4
	if maxJitter > headroom {
		maxJitter = headroom
	}
	if maxJitter <= 0 {
		return base
	}

	jitter := time.Duration(rand.Int64N(int64(maxJitter) + 1))
	return base + jitter
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
