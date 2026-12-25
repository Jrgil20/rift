package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/http/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Jrgil20/rift/internal/acl"
	"github.com/Jrgil20/rift/internal/mux"
	"github.com/Jrgil20/rift/internal/pki"
	"github.com/Jrgil20/rift/internal/protocol"
	"github.com/Jrgil20/rift/internal/proxy"
	"github.com/Jrgil20/rift/internal/registry"
	"github.com/hashicorp/yamux"
)

const (
	defaultBaseDomain        = "localhost"
	defaultTCPBindHost       = "127.0.0.1"
	defaultReadHeaderTimeout = 5 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	handshakeTimeout         = 10 * time.Second
	defaultRegisterTimeout   = 10 * time.Second
	shutdownNoticeTimeout    = 200 * time.Millisecond
)

var (
	// ErrInvalidConfig indicates a missing or invalid Server configuration field.
	ErrInvalidConfig = errors.New("server: invalid config")
	// ErrAlreadyStarted indicates Start was called more than once on the same Server.
	ErrAlreadyStarted = errors.New("server: already started")
	// ErrServerClosed indicates an operation was attempted after Shutdown.
	ErrServerClosed = errors.New("server: closed")
)

// Config configures the rift edge server (control mTLS, L7 HTTP, L4 TCP, and diagnostics).
type Config struct {
	ControlAddr       string
	HTTPAddr          string
	BaseDomain        string
	TCPBindHost       string
	TLSConfig         *tls.Config
	ACL               *acl.Engine
	MuxOptions        mux.Options
	ReadHeaderTimeout time.Duration
	IdleTimeout       time.Duration
	RegisterTimeout   time.Duration
	MetricsAddr       string
	EnablePprof       bool
	Logger            *slog.Logger
}

type httpTunnel struct {
	rp        *httputil.ReverseProxy
	transport *http.Transport
}

type tcpActiveSession struct {
	session *yamux.Session
	ctx     context.Context
}

type tcpTunnel struct {
	port      int
	cn        string
	ln        net.Listener
	sessionID string
	active    atomic.Pointer[tcpActiveSession]
}

type ctrlConn struct {
	stream  net.Conn
	writeMu sync.Mutex
}

func (c *ctrlConn) writeFrame(msgType byte, payload any, timeout time.Duration) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if timeout > 0 {
		_ = c.stream.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = c.stream.SetWriteDeadline(time.Time{}) }()
	}
	return protocol.WriteFrame(c.stream, msgType, payload)
}

// Server accepts mTLS control connections from rift clients and routes public L4 TCP
// and L7 HTTP/WebSocket traffic through multiplexed yamux streams.
type Server struct {
	cfg Config
	reg *registry.Registry

	logger *slog.Logger

	mu          sync.Mutex
	started     bool
	closed      bool
	controlLn   net.Listener
	httpLn      net.Listener
	metricsLn   net.Listener
	httpSrv     *http.Server
	metricsSrv  *http.Server
	controlAddr string
	httpAddr    string
	metricsAddr string

	ctx    context.Context
	cancel context.CancelFunc

	wg        sync.WaitGroup
	watcherWG sync.WaitGroup

	stopWatcherOnce sync.Once
	stopWatcherCh   chan struct{}

	shutdownOnce sync.Once
	shutdownDone chan struct{}
	shutdownErr  error

	tcpMu        sync.Mutex
	tcpListeners map[int]*tcpTunnel

	ctrlMu      sync.Mutex
	ctrlStreams map[string]*ctrlConn

	takeovers      atomic.Uint64
	authRejections atomic.Uint64
}

// New validates cfg, applies defaults, and constructs a Server ready to be started.
func New(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.ControlAddr) == "" {
		return nil, fmt.Errorf("%w: ControlAddr is required", ErrInvalidConfig)
	}
	if cfg.TLSConfig == nil {
		return nil, fmt.Errorf("%w: TLSConfig is required", ErrInvalidConfig)
	}
	if cfg.EnablePprof && strings.TrimSpace(cfg.MetricsAddr) != "" {
		if !isLoopbackAddr(cfg.MetricsAddr) {
			return nil, fmt.Errorf("%w: refusing to expose /debug/pprof/ on non-loopback MetricsAddr %q", ErrInvalidConfig, cfg.MetricsAddr)
		}
	}

	normalized := cfg
	normalized.TLSConfig = cfg.TLSConfig.Clone()
	if strings.TrimSpace(normalized.BaseDomain) == "" {
		normalized.BaseDomain = defaultBaseDomain
	}
	if normalized.TCPBindHost == "" {
		normalized.TCPBindHost = defaultTCPBindHost
	}
	if normalized.ACL == nil {
		normalized.ACL = acl.NewAllowAll()
	}
	if normalized.ReadHeaderTimeout <= 0 {
		normalized.ReadHeaderTimeout = defaultReadHeaderTimeout
	}
	if normalized.IdleTimeout <= 0 {
		normalized.IdleTimeout = defaultIdleTimeout
	}
	if normalized.RegisterTimeout <= 0 {
		normalized.RegisterTimeout = defaultRegisterTimeout
	}
	if normalized.Logger == nil {
		normalized.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	return &Server{
		cfg:           normalized,
		reg:           registry.New(),
		logger:        normalized.Logger,
		stopWatcherCh: make(chan struct{}),
		shutdownDone:  make(chan struct{}),
		tcpListeners:  make(map[int]*tcpTunnel),
		ctrlStreams:   make(map[string]*ctrlConn),
	}, nil
}

// Start binds the control listener and optional HTTP and metrics listeners, then
// launches background accept loops and returns immediately.
func (s *Server) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrServerClosed
	}
	if s.started {
		return ErrAlreadyStarted
	}

	controlLn, err := net.Listen("tcp", s.cfg.ControlAddr)
	if err != nil {
		return fmt.Errorf("server: listen control %q: %w", s.cfg.ControlAddr, err)
	}

	var httpLn net.Listener
	if s.cfg.HTTPAddr != "" {
		httpLn, err = net.Listen("tcp", s.cfg.HTTPAddr)
		if err != nil {
			_ = controlLn.Close()
			return fmt.Errorf("server: listen http %q: %w", s.cfg.HTTPAddr, err)
		}
	}

	var metricsLn net.Listener
	if s.cfg.MetricsAddr != "" {
		metricsLn, err = net.Listen("tcp", s.cfg.MetricsAddr)
		if err != nil {
			if httpLn != nil {
				_ = httpLn.Close()
			}
			_ = controlLn.Close()
			return fmt.Errorf("server: listen metrics %q: %w", s.cfg.MetricsAddr, err)
		}
	}

	s.ctx, s.cancel = context.WithCancel(ctx)
	s.controlLn = controlLn
	s.controlAddr = controlLn.Addr().String()
	s.httpLn = httpLn
	if httpLn != nil {
		s.httpAddr = httpLn.Addr().String()
		s.httpSrv = &http.Server{
			Handler:           http.HandlerFunc(s.serveHTTP),
			ReadHeaderTimeout: s.cfg.ReadHeaderTimeout,
			IdleTimeout:       s.cfg.IdleTimeout,
			BaseContext:       func(net.Listener) context.Context { return s.ctx },
		}
	}
	s.metricsLn = metricsLn
	if metricsLn != nil {
		s.metricsAddr = metricsLn.Addr().String()
		s.metricsSrv = &http.Server{
			Handler:           s.newMetricsHandler(),
			ReadHeaderTimeout: s.cfg.ReadHeaderTimeout,
			IdleTimeout:       s.cfg.IdleTimeout,
			BaseContext:       func(net.Listener) context.Context { return s.ctx },
		}
	}
	s.started = true

	s.wg.Add(1)
	go s.serveControl()

	if s.httpSrv != nil && s.httpLn != nil {
		srv := s.httpSrv
		ln := s.httpLn
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Warn("http server exited with error", "error", err)
			}
		}()
	}

	if s.metricsSrv != nil && s.metricsLn != nil {
		srv := s.metricsSrv
		ln := s.metricsLn
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Warn("metrics server exited with error", "error", err)
			}
		}()
	}

	if ctx.Done() != nil {
		s.watcherWG.Add(1)
		go func() {
			defer s.watcherWG.Done()
			select {
			case <-ctx.Done():
				_ = s.shutdown(context.WithoutCancel(ctx), true)
			case <-s.stopWatcherCh:
			}
		}()
	}

	return nil
}

// ControlAddr returns the bound control listener address, or "" if not started.
func (s *Server) ControlAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.controlAddr
}

// HTTPAddr returns the bound HTTP listener address, or "" if disabled or not started.
func (s *Server) HTTPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.httpAddr
}

// MetricsAddr returns the bound metrics listener address, or "" if disabled or not started.
func (s *Server) MetricsAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.metricsAddr
}

// Shutdown gracefully notifies active control clients, closes all listeners,
// shuts down HTTP and metrics servers, tears down active tunnels, and waits
// for every server goroutine to exit.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.shutdown(ctx, false)
}

func (s *Server) shutdown(ctx context.Context, fromWatcher bool) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.shutdownOnce.Do(func() {
		s.shutdownErr = s.doShutdown(ctx)
		close(s.shutdownDone)
	})
	<-s.shutdownDone
	if !fromWatcher {
		s.watcherWG.Wait()
	}
	return s.shutdownErr
}

func (s *Server) doShutdown(ctx context.Context) error {
	s.stopWatcherOnce.Do(func() {
		close(s.stopWatcherCh)
	})

	s.mu.Lock()
	s.closed = true
	started := s.started
	controlLn := s.controlLn
	httpSrv := s.httpSrv
	metricsSrv := s.metricsSrv
	cancel := s.cancel
	s.mu.Unlock()

	if !started {
		return s.reg.Close()
	}

	var errs []error

	if controlLn != nil {
		if err := controlLn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}

	s.sendShutdownNotices()

	for _, entry := range s.reg.List() {
		if ht, ok := entry.Opener.(*httpTunnel); ok && ht != nil && ht.transport != nil {
			ht.transport.CloseIdleConnections()
		}
	}

	if cancel != nil {
		cancel()
	}

	if err := s.reg.Close(); err != nil {
		errs = append(errs, err)
	}

	if err := s.closeAllTCPListeners(); err != nil {
		errs = append(errs, err)
	}

	if httpSrv != nil {
		if err := httpSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
			if closeErr := httpSrv.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
				errs = append(errs, closeErr)
			}
		}
	}

	if metricsSrv != nil {
		if err := metricsSrv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
			if closeErr := metricsSrv.Close(); closeErr != nil && !errors.Is(closeErr, http.ErrServerClosed) {
				errs = append(errs, closeErr)
			}
		}
	}

	s.wg.Wait()
	return errors.Join(errs...)
}

func (s *Server) sendShutdownNotices() {
	s.ctrlMu.Lock()
	conns := make([]*ctrlConn, 0, len(s.ctrlStreams))
	for _, cc := range s.ctrlStreams {
		conns = append(conns, cc)
	}
	s.ctrlMu.Unlock()

	notice := protocol.ShutdownNotice{Reason: "server shutdown"}
	for _, cc := range conns {
		_ = cc.writeFrame(protocol.MsgShutdownNotice, notice, shutdownNoticeTimeout)
	}
}

func (s *Server) closeAllTCPListeners() error {
	s.tcpMu.Lock()
	listeners := make([]net.Listener, 0, len(s.tcpListeners))
	for port, tt := range s.tcpListeners {
		listeners = append(listeners, tt.ln)
		delete(s.tcpListeners, port)
	}
	s.tcpMu.Unlock()

	var errs []error
	for _, ln := range listeners {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Server) serveControl() {
	defer s.wg.Done()

	for {
		rawConn, err := s.controlLn.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("control listener accept error", "error", err)
			return
		}

		s.wg.Add(1)
		go s.handleControlConn(rawConn)
	}
}

func (s *Server) handleControlConn(rawConn net.Conn) {
	defer s.wg.Done()

	tlsConn := tls.Server(rawConn, s.cfg.TLSConfig)
	var session *yamux.Session
	defer func() {
		if session != nil {
			_ = session.Close()
		} else {
			_ = tlsConn.Close()
		}
	}()

	hsCtx, hsCancel := context.WithTimeout(s.ctx, handshakeTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		if s.ctx.Err() == nil {
			s.authRejections.Add(1)
			s.logger.Warn("control tls handshake failed", "remote_addr", rawConn.RemoteAddr().String(), "error", err)
		}
		return
	}

	cn, err := pki.ExtractClientCN(tlsConn.ConnectionState())
	if err != nil {
		s.authRejections.Add(1)
		s.logger.Warn("control tls rejected empty CN", "remote_addr", rawConn.RemoteAddr().String(), "error", err)
		return
	}

	session, err = mux.NewServer(tlsConn, s.cfg.MuxOptions)
	if err != nil {
		s.logger.Warn("yamux server initialization failed", "cn", cn, "error", err)
		return
	}

	stopClose := context.AfterFunc(s.ctx, func() {
		_ = session.Close()
	})
	defer stopClose()

	ctrlStream, err := acceptControlStream(session, s.cfg.RegisterTimeout)
	if err != nil {
		if s.ctx.Err() == nil {
			s.logger.Debug("accept control stream failed", "cn", cn, "error", err)
		}
		return
	}
	defer func() { _ = ctrlStream.Close() }()

	if err := ctrlStream.SetReadDeadline(time.Now().Add(s.cfg.RegisterTimeout)); err != nil {
		return
	}
	msgType, payload, err := protocol.ReadFrame(ctrlStream)
	if err != nil {
		if s.ctx.Err() == nil {
			s.logger.Debug("read register frame failed", "cn", cn, "error", err)
		}
		return
	}
	if err := ctrlStream.SetReadDeadline(time.Time{}); err != nil {
		return
	}

	cc := &ctrlConn{stream: ctrlStream}

	if msgType != protocol.MsgRegisterReq {
		s.sendRegisterError(cc, protocol.ErrCodeInvalidRequest, "expected RegisterReq as first control frame")
		return
	}

	req, err := protocol.Decode[protocol.RegisterReq](payload)
	if err != nil {
		s.sendRegisterError(cc, protocol.ErrCodeInvalidRequest, err.Error())
		return
	}

	switch req.Mode {
	case "http":
		s.handleHTTPTunnel(cn, req, session, cc)
	case "tcp":
		s.handleTCPTunnel(cn, req, session, cc)
	default:
		s.sendRegisterError(cc, protocol.ErrCodeInvalidRequest, fmt.Sprintf("unsupported tunnel mode %q", req.Mode))
	}
}

func acceptControlStream(session *yamux.Session, timeout time.Duration) (net.Conn, error) {
	timer := time.AfterFunc(timeout, func() {
		_ = session.Close()
	})
	defer timer.Stop()

	return session.AcceptStream()
}

func (s *Server) handleHTTPTunnel(cn string, req protocol.RegisterReq, session *yamux.Session, cc *ctrlConn) {
	sub := strings.ToLower(strings.TrimSpace(req.Subdomain))
	if !isValidSubdomain(sub) {
		s.sendRegisterError(cc, protocol.ErrCodeInvalidRequest, "invalid subdomain")
		return
	}

	key := registry.HTTPKey(sub)
	if err := s.cfg.ACL.AllowHTTP(cn, sub, 0); err != nil {
		s.logAndSendACLError(cc, cn, key, err)
		return
	}

	tunnelCtx, tunnelCancel := context.WithCancel(s.ctx)
	defer tunnelCancel()

	opener := func(ctx context.Context) (net.Conn, error) {
		return session.OpenStream()
	}
	rp, transport := proxy.NewL7ReverseProxy(opener, nil)
	defer transport.CloseIdleConnections()

	ht := &httpTunnel{
		rp:        rp,
		transport: transport,
	}

	sessionID, takeover, evicted, err := s.reg.RegisterWithCheck(registry.Entry{
		Key:       key,
		CN:        cn,
		Mode:      "http",
		Subdomain: sub,
		Session:   session,
		Opener:    ht,
		Cancel:    tunnelCancel,
	}, func(activeForCN int) error {
		return s.cfg.ACL.AllowHTTP(cn, sub, activeForCN)
	})
	if err != nil {
		s.handleRegisterError(cc, cn, key, err)
		return
	}
	defer func() {
		s.reg.Unregister(key, sessionID)
	}()

	if takeover {
		s.takeovers.Add(1)
		if evicted != nil {
			if oldHT, ok := evicted.Opener.(*httpTunnel); ok && oldHT != nil && oldHT.transport != nil {
				oldHT.transport.CloseIdleConnections()
			}
		}
	}

	s.trackControlStream(sessionID, cc)
	defer s.untrackControlStream(sessionID)

	resp := protocol.RegisterResp{
		OK:               true,
		AssignedEndpoint: s.formatHTTPEndpoint(sub),
		SessionID:        sessionID,
		Takeover:         takeover,
	}
	if err := cc.writeFrame(protocol.MsgRegisterResp, resp, s.cfg.RegisterTimeout); err != nil {
		return
	}

	s.runControlLoop(tunnelCtx, cn, sessionID, cc)
}

func (s *Server) handleTCPTunnel(cn string, req protocol.RegisterReq, session *yamux.Session, cc *ctrlConn) {
	if req.RemotePort < 0 || req.RemotePort > 65535 {
		s.sendRegisterError(cc, protocol.ErrCodeInvalidRequest, "remote_port must be between 0 and 65535")
		return
	}

	tunnelCtx, tunnelCancel := context.WithCancel(s.ctx)
	defer tunnelCancel()

	var (
		key       string
		port      int
		sessionID string
		takeover  bool
		tt        *tcpTunnel
		isNewLn   bool
	)

	if req.RemotePort == 0 {
		if err := s.cfg.ACL.AllowTCP(cn, 0, 0); err != nil {
			s.logAndSendACLError(cc, cn, "tcp:0", err)
			return
		}

		ln, err := net.Listen("tcp", net.JoinHostPort(s.bindHost(), "0"))
		if err != nil {
			s.sendRegisterError(cc, protocol.ErrCodeInternal, fmt.Sprintf("listen tcp ephemeral: %v", err))
			return
		}
		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok {
			_ = ln.Close()
			s.sendRegisterError(cc, protocol.ErrCodeInternal, "unexpected listener address type")
			return
		}
		port = tcpAddr.Port
		key = registry.TCPKey(port)

		s.tcpMu.Lock()
		var regErr error
		sessionID, takeover, _, regErr = s.reg.RegisterWithCheck(registry.Entry{
			Key:     key,
			CN:      cn,
			Mode:    "tcp",
			Port:    port,
			Session: session,
			Cancel:  tunnelCancel,
		}, func(activeForCN int) error {
			return s.cfg.ACL.AllowTCP(cn, 0, activeForCN)
		})
		if regErr != nil {
			s.tcpMu.Unlock()
			_ = ln.Close()
			s.handleRegisterError(cc, cn, key, regErr)
			return
		}

		tt = &tcpTunnel{
			port:      port,
			cn:        cn,
			ln:        ln,
			sessionID: sessionID,
		}
		tt.active.Store(&tcpActiveSession{session: session, ctx: tunnelCtx})
		s.tcpListeners[port] = tt
		isNewLn = true
		s.tcpMu.Unlock()
	} else {
		port = req.RemotePort
		key = registry.TCPKey(port)
		if err := s.cfg.ACL.AllowTCP(cn, port, 0); err != nil {
			s.logAndSendACLError(cc, cn, key, err)
			return
		}

		s.tcpMu.Lock()
		existingTT, exists := s.tcpListeners[port]
		if exists {
			if existingTT.cn != cn {
				s.tcpMu.Unlock()
				s.sendRegisterError(cc, protocol.ErrCodeResourceInUse, registry.ErrResourceInUse.Error())
				return
			}

			var regErr error
			sessionID, takeover, _, regErr = s.reg.RegisterWithCheck(registry.Entry{
				Key:     key,
				CN:      cn,
				Mode:    "tcp",
				Port:    port,
				Session: session,
				Cancel:  tunnelCancel,
			}, func(activeForCN int) error {
				return s.cfg.ACL.AllowTCP(cn, port, activeForCN)
			})
			if regErr != nil {
				s.tcpMu.Unlock()
				s.handleRegisterError(cc, cn, key, regErr)
				return
			}

			existingTT.active.Store(&tcpActiveSession{session: session, ctx: tunnelCtx})
			existingTT.sessionID = sessionID
			tt = existingTT
			s.tcpMu.Unlock()
		} else {
			ln, err := net.Listen("tcp", net.JoinHostPort(s.bindHost(), strconv.Itoa(port)))
			if err != nil {
				s.tcpMu.Unlock()
				s.sendRegisterError(cc, protocol.ErrCodeInternal, fmt.Sprintf("listen tcp %d: %v", port, err))
				return
			}

			var regErr error
			sessionID, takeover, _, regErr = s.reg.RegisterWithCheck(registry.Entry{
				Key:     key,
				CN:      cn,
				Mode:    "tcp",
				Port:    port,
				Session: session,
				Cancel:  tunnelCancel,
			}, func(activeForCN int) error {
				return s.cfg.ACL.AllowTCP(cn, port, activeForCN)
			})
			if regErr != nil {
				s.tcpMu.Unlock()
				_ = ln.Close()
				s.handleRegisterError(cc, cn, key, regErr)
				return
			}

			tt = &tcpTunnel{
				port:      port,
				cn:        cn,
				ln:        ln,
				sessionID: sessionID,
			}
			tt.active.Store(&tcpActiveSession{session: session, ctx: tunnelCtx})
			s.tcpListeners[port] = tt
			isNewLn = true
			s.tcpMu.Unlock()
		}
	}

	defer func() {
		s.tcpMu.Lock()
		removed := s.reg.Unregister(key, sessionID)
		if removed {
			if curTT, ok := s.tcpListeners[port]; ok && curTT.sessionID == sessionID {
				delete(s.tcpListeners, port)
				_ = curTT.ln.Close()
			}
		}
		s.tcpMu.Unlock()
	}()

	if isNewLn {
		s.wg.Add(1)
		go s.acceptTCP(tt)
	}

	if takeover {
		s.takeovers.Add(1)
	}

	s.trackControlStream(sessionID, cc)
	defer s.untrackControlStream(sessionID)

	resp := protocol.RegisterResp{
		OK:               true,
		AssignedEndpoint: tt.ln.Addr().String(),
		SessionID:        sessionID,
		Takeover:         takeover,
	}
	if err := cc.writeFrame(protocol.MsgRegisterResp, resp, s.cfg.RegisterTimeout); err != nil {
		return
	}

	s.runControlLoop(tunnelCtx, cn, sessionID, cc)
}

func (s *Server) acceptTCP(tt *tcpTunnel) {
	defer s.wg.Done()

	for {
		pubConn, err := tt.ln.Accept()
		if err != nil {
			if s.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("tcp listener accept error", "port", tt.port, "error", err)
			return
		}

		cur := tt.active.Load()
		if cur == nil || cur.session == nil {
			_ = pubConn.Close()
			continue
		}

		stream, err := cur.session.OpenStream()
		if err != nil {
			s.logger.Debug("open yamux stream for tcp connection failed", "port", tt.port, "error", err)
			_ = pubConn.Close()
			continue
		}

		s.wg.Add(1)
		go func(c, st net.Conn, bridgeCtx context.Context) {
			defer s.wg.Done()
			defer func() { _ = c.Close() }()
			defer func() { _ = st.Close() }()
			if err := proxy.Bridge(bridgeCtx, c, st); err != nil {
				s.logger.Debug("tcp bridge ended with error", "port", tt.port, "error", err)
			}
		}(pubConn, stream, cur.ctx)
	}
}

func (s *Server) runControlLoop(tunnelCtx context.Context, cn, sessionID string, cc *ctrlConn) {
	stopClose := context.AfterFunc(tunnelCtx, func() {
		_ = cc.stream.Close()
	})
	defer stopClose()

	for {
		msgType, payload, err := protocol.ReadFrame(cc.stream)
		if err != nil {
			return
		}

		switch msgType {
		case protocol.MsgPing:
			ping, err := protocol.Decode[protocol.Ping](payload)
			if err != nil {
				s.logger.Warn("invalid ping payload", "cn", cn, "session_id", sessionID, "error", err)
				return
			}
			if err := cc.writeFrame(protocol.MsgPong, protocol.Pong(ping), defaultRegisterTimeout); err != nil {
				return
			}
		case protocol.MsgShutdownNotice:
			s.logger.Debug("client sent shutdown notice", "cn", cn, "session_id", sessionID)
			return
		default:
			s.logger.Debug("ignoring unexpected control frame", "cn", cn, "session_id", sessionID, "msg_type", msgType)
		}
	}
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	sub, ok := proxy.ExtractSubdomain(r.Host, s.cfg.BaseDomain)
	if !ok {
		writeTunnelNotFound(w)
		return
	}

	entry, found := s.reg.Lookup(registry.HTTPKey(sub))
	if !found {
		writeTunnelNotFound(w)
		return
	}

	ht, ok := entry.Opener.(*httpTunnel)
	if !ok || ht == nil || ht.rp == nil {
		writeTunnelNotFound(w)
		return
	}

	ht.rp.ServeHTTP(w, r)
}

func writeTunnelNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = io.WriteString(w, `{"error":"bad_gateway","message":"tunnel not found"}`+"\n")
}

func (s *Server) newMetricsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", s.serveMetrics)
	if s.cfg.EnablePprof {
		mux.HandleFunc("/debug/pprof/", pprof.Index)
		mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	}
	return mux
}

func (s *Server) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	activeTunnels := len(s.reg.List())
	takeovers := s.takeovers.Load()
	authRejections := s.authRejections.Load()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w,
		"# HELP rift_active_tunnels Number of currently active tunnels.\n"+
			"# TYPE rift_active_tunnels gauge\n"+
			"rift_active_tunnels %d\n"+
			"# HELP rift_takeovers_total Total number of tunnel session takeovers.\n"+
			"# TYPE rift_takeovers_total counter\n"+
			"rift_takeovers_total %d\n"+
			"# HELP rift_auth_rejections_total Total number of rejected authentication or authorization attempts.\n"+
			"# TYPE rift_auth_rejections_total counter\n"+
			"rift_auth_rejections_total %d\n",
		activeTunnels,
		takeovers,
		authRejections,
	)
}

func (s *Server) handleRegisterError(cc *ctrlConn, cn, resource string, err error) {
	switch {
	case errors.Is(err, registry.ErrResourceInUse):
		s.sendRegisterError(cc, protocol.ErrCodeResourceInUse, err.Error())
	case errors.Is(err, acl.ErrUnauthorized), errors.Is(err, acl.ErrMaxTunnelsExceeded):
		s.logAndSendACLError(cc, cn, resource, err)
	default:
		s.sendRegisterError(cc, protocol.ErrCodeInternal, err.Error())
	}
}

func (s *Server) logAndSendACLError(cc *ctrlConn, cn, resource string, err error) {
	errCode := protocol.ErrCodeUnauthorized
	if errors.Is(err, acl.ErrMaxTunnelsExceeded) {
		errCode = protocol.ErrCodeMaxTunnels
	} else {
		s.authRejections.Add(1)
	}
	s.logger.Warn("acl rejected tunnel registration", "cn", cn, "resource", resource, "error_code", errCode, "error", err)
	s.sendRegisterError(cc, errCode, err.Error())
}

func (s *Server) sendRegisterError(cc *ctrlConn, code, msg string) {
	_ = cc.writeFrame(protocol.MsgRegisterResp, protocol.RegisterResp{
		OK:        false,
		ErrorCode: code,
		ErrorMsg:  msg,
	}, s.cfg.RegisterTimeout)
}

func (s *Server) trackControlStream(sessionID string, cc *ctrlConn) {
	s.ctrlMu.Lock()
	s.ctrlStreams[sessionID] = cc
	s.ctrlMu.Unlock()
}

func (s *Server) untrackControlStream(sessionID string) {
	s.ctrlMu.Lock()
	delete(s.ctrlStreams, sessionID)
	s.ctrlMu.Unlock()
}

func (s *Server) formatHTTPEndpoint(sub string) string {
	host := sub + "." + s.cfg.BaseDomain
	if s.httpLn == nil {
		return host
	}
	if tcpAddr, ok := s.httpLn.Addr().(*net.TCPAddr); ok {
		return net.JoinHostPort(host, strconv.Itoa(tcpAddr.Port))
	}
	return host
}

func (s *Server) bindHost() string {
	if s.cfg.TCPBindHost == "*" {
		return ""
	}
	return s.cfg.TCPBindHost
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isValidSubdomain(sub string) bool {
	if len(sub) == 0 || len(sub) > 253 {
		return false
	}
	for _, label := range strings.Split(sub, ".") {
		if len(label) < 1 || len(label) > 63 {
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
