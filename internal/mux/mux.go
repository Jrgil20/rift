package mux

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/hashicorp/yamux"
)

const (
	defaultAcceptBacklog          = 256
	defaultKeepAliveInterval      = 5 * time.Second
	defaultConnectionWriteTimeout = 5 * time.Second
	defaultMaxStreamWindowSize    = 262144 // 256 KB
)

// Options configures a yamux multiplexed session.
type Options struct {
	AcceptBacklog          int
	KeepAliveInterval      time.Duration
	ConnectionWriteTimeout time.Duration
	MaxStreamWindowSize    uint32
	LogOutput              io.Writer
}

// DefaultOptions returns the baseline multiplexer options defined in SPEC §5.1.
func DefaultOptions() Options {
	return Options{
		AcceptBacklog:          defaultAcceptBacklog,
		KeepAliveInterval:      defaultKeepAliveInterval,
		ConnectionWriteTimeout: defaultConnectionWriteTimeout,
		MaxStreamWindowSize:    defaultMaxStreamWindowSize,
		LogOutput:              io.Discard,
	}
}

// NewConfig builds a yamux.Config by merging non-zero fields of opts over DefaultOptions.
func NewConfig(opts Options) *yamux.Config {
	defaults := DefaultOptions()

	cfg := yamux.DefaultConfig()
	cfg.AcceptBacklog = defaults.AcceptBacklog
	if opts.AcceptBacklog != 0 {
		cfg.AcceptBacklog = opts.AcceptBacklog
	}

	cfg.EnableKeepAlive = true

	cfg.KeepAliveInterval = defaults.KeepAliveInterval
	if opts.KeepAliveInterval != 0 {
		cfg.KeepAliveInterval = opts.KeepAliveInterval
	}

	cfg.ConnectionWriteTimeout = defaults.ConnectionWriteTimeout
	if opts.ConnectionWriteTimeout != 0 {
		cfg.ConnectionWriteTimeout = opts.ConnectionWriteTimeout
	}

	cfg.MaxStreamWindowSize = defaults.MaxStreamWindowSize
	if opts.MaxStreamWindowSize != 0 {
		cfg.MaxStreamWindowSize = opts.MaxStreamWindowSize
	}

	cfg.Logger = nil
	cfg.LogOutput = defaults.LogOutput
	if opts.LogOutput != nil {
		cfg.LogOutput = opts.LogOutput
	}
	if cfg.LogOutput == nil {
		cfg.LogOutput = io.Discard
	}

	return cfg
}

// NewClient initializes a client-side yamux session over conn.
func NewClient(conn net.Conn, opts Options) (*yamux.Session, error) {
	if conn == nil {
		return nil, errors.New("mux: nil connection")
	}
	session, err := yamux.Client(conn, NewConfig(opts))
	if err != nil {
		return nil, fmt.Errorf("mux: client session: %w", err)
	}
	return session, nil
}

// NewServer initializes a server-side yamux session over conn.
func NewServer(conn net.Conn, opts Options) (*yamux.Session, error) {
	if conn == nil {
		return nil, errors.New("mux: nil connection")
	}
	session, err := yamux.Server(conn, NewConfig(opts))
	if err != nil {
		return nil, fmt.Errorf("mux: server session: %w", err)
	}
	return session, nil
}
