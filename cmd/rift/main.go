package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Jrgil20/rift/internal/acl"
	"github.com/Jrgil20/rift/internal/client"
	"github.com/Jrgil20/rift/internal/inspector"
	"github.com/Jrgil20/rift/internal/pki"
	"github.com/Jrgil20/rift/internal/server"
	"github.com/Jrgil20/rift/internal/tui"
)

const (
	defaultControlAddr = "127.0.0.1:4443"
	defaultHTTPAddr    = "127.0.0.1:8080"
	defaultBaseDomain  = "localhost"
	shutdownTimeout    = 5 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printRootUsage(stdout)
		return 0
	case "pki":
		return runPKI(args[1:], stdout, stderr)
	case "serve":
		return runServe(args[1:], stdout, stderr)
	case "http":
		return runHTTP(args[1:], stdout, stderr)
	case "tcp":
		return runTCP(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", args[0])
		printRootUsage(stderr)
		return 2
	}
}

func runPKI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printPKIUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printPKIUsage(stdout)
		return 0
	case "init":
		return runPKIInit(args[1:], stdout, stderr)
	case "issue":
		return runPKIIssue(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "error: unknown pki subcommand %q\n\n", args[0])
		printPKIUsage(stderr)
		return 2
	}
}

func runPKIInit(args []string, stdout, stderr io.Writer) int {
	var outDir string

	fs := newFlagSet("rift pki init")
	fs.StringVar(&outDir, "out", "", "Output directory for ca.crt and ca.key (required)")
	usage := func(w io.Writer) {
		printFlagUsage(w, "rift pki init --out <dir>", fs)
	}

	if code, ok := parseSimpleFlags(fs, args, stdout, stderr, usage); !ok {
		return code
	}

	if strings.TrimSpace(outDir) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --out is required")
		usage(stderr)
		return 2
	}

	if err := pki.InitCA(outDir); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "CA initialized in %s (ca.crt, ca.key)\n", outDir)
	return 0
}

func runPKIIssue(args []string, stdout, stderr io.Writer) int {
	var (
		caDir    string
		cn       string
		certType string
		sansRaw  string
		outDir   string
	)

	fs := newFlagSet("rift pki issue")
	fs.StringVar(&caDir, "ca", "", "Directory containing ca.crt and ca.key (required)")
	fs.StringVar(&cn, "cn", "", "Certificate Common Name (required)")
	fs.StringVar(&certType, "type", "", "Certificate type: server or client (required)")
	fs.StringVar(&sansRaw, "sans", "", "Comma-separated list of DNS/IP SANs")
	fs.StringVar(&outDir, "out", "", "Output directory for <cn>.crt and <cn>.key (defaults to --ca)")
	usage := func(w io.Writer) {
		printFlagUsage(w, "rift pki issue --ca <dir> --cn <name> --type <server|client> [--sans <list>] [--out <dir>]", fs)
	}

	if code, ok := parseSimpleFlags(fs, args, stdout, stderr, usage); !ok {
		return code
	}

	if strings.TrimSpace(caDir) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --ca is required")
		usage(stderr)
		return 2
	}
	if strings.TrimSpace(cn) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --cn is required")
		usage(stderr)
		return 2
	}
	if certType != "server" && certType != "client" {
		_, _ = fmt.Fprintln(stderr, "error: --type must be \"server\" or \"client\"")
		usage(stderr)
		return 2
	}

	sans := parseSANs(sansRaw)
	certPath, keyPath, err := pki.IssueCertFiles(caDir, cn, certType, sans, outDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	_, _ = fmt.Fprintf(stdout, "Issued %s certificate for CN=%s: %s, %s\n", certType, cn, certPath, keyPath)
	return 0
}

func runServe(args []string, stdout, stderr io.Writer) int {
	var (
		controlAddr string
		httpAddr    string
		baseDomain  string
		caPath      string
		certPath    string
		keyPath     string
		aclPath     string
		metricsAddr string
		enablePprof bool
	)

	fs := newFlagSet("rift serve")
	fs.StringVar(&controlAddr, "control-addr", defaultControlAddr, "mTLS control listener address")
	fs.StringVar(&httpAddr, "http-addr", defaultHTTPAddr, "Public HTTP/WebSocket listener address")
	fs.StringVar(&baseDomain, "base-domain", defaultBaseDomain, "Base domain for HTTP subdomain routing")
	fs.StringVar(&caPath, "ca", "", "Path to CA certificate PEM (required)")
	fs.StringVar(&certPath, "cert", "", "Path to server certificate PEM (required)")
	fs.StringVar(&keyPath, "key", "", "Path to server private key PEM (required)")
	fs.StringVar(&aclPath, "acl", "", "Optional path to YAML ACL policy file")
	fs.StringVar(&metricsAddr, "metrics-addr", "", "Optional Prometheus /metrics listener address")
	fs.BoolVar(&enablePprof, "pprof", false, "Mount /debug/pprof/ on --metrics-addr (secure by default: requires --metrics-addr)")

	usage := func(w io.Writer) {
		printFlagUsage(w, "rift serve --ca <crt> --cert <crt> --key <key> [flags]", fs)
	}

	if code, ok := parseSimpleFlags(fs, args, stdout, stderr, usage); !ok {
		return code
	}

	if strings.TrimSpace(caPath) == "" || strings.TrimSpace(certPath) == "" || strings.TrimSpace(keyPath) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --ca, --cert, and --key are required")
		usage(stderr)
		return 2
	}

	if enablePprof && strings.TrimSpace(metricsAddr) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --pprof requires --metrics-addr bound to a loopback address (e.g. 127.0.0.1:6060)")
		usage(stderr)
		return 2
	}

	tlsCfg, err := pki.ServerTLSConfigFromFiles(caPath, certPath, keyPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: load server TLS config: %v\n", err)
		return 1
	}

	aclEngine := acl.NewAllowAll()
	if strings.TrimSpace(aclPath) != "" {
		aclEngine, err = acl.LoadFile(aclPath)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "error: load ACL file: %v\n", err)
			return 1
		}
	}

	logger := slog.New(slog.NewJSONHandler(stdout, nil))
	srv, err := server.New(server.Config{
		ControlAddr: controlAddr,
		HTTPAddr:    httpAddr,
		BaseDomain:  baseDomain,
		TLSConfig:   tlsCfg,
		ACL:         aclEngine,
		MetricsAddr: metricsAddr,
		EnablePprof: enablePprof,
		Logger:      logger,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: create server: %v\n", err)
		return 1
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := srv.Start(context.Background()); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: start server: %v\n", err)
		return 1
	}

	logger.Info(
		"rift server started",
		"control_addr", srv.ControlAddr(),
		"http_addr", srv.HTTPAddr(),
		"base_domain", baseDomain,
		"metrics_addr", srv.MetricsAddr(),
		"pprof", enablePprof,
	)

	<-sigCtx.Done()
	stop()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("server shutdown error", "error", err)
		return 1
	}

	logger.Info("rift server stopped")
	return 0
}

func runHTTP(args []string, stdout, stderr io.Writer) int {
	var (
		serverAddr    string
		subdomain     string
		caPath        string
		certPath      string
		keyPath       string
		headless      bool
		metricsAddr   string
		redactHeaders bool
	)

	fs := newFlagSet("rift http")
	fs.StringVar(&serverAddr, "server", "", "Server mTLS control address (required)")
	fs.StringVar(&subdomain, "subdomain", "", "Subdomain to register (required)")
	fs.StringVar(&caPath, "ca", "", "Path to CA certificate PEM (required)")
	fs.StringVar(&certPath, "cert", "", "Path to client certificate PEM (required)")
	fs.StringVar(&keyPath, "key", "", "Path to client private key PEM (required)")
	fs.BoolVar(&headless, "headless", false, "Run in headless JSON logging mode without TUI")
	fs.StringVar(&metricsAddr, "metrics-addr", "", "Optional Prometheus /metrics listener address")
	fs.BoolVar(&redactHeaders, "redact-headers", true, "Redact sensitive headers (Authorization, Cookie, Set-Cookie) in inspector captures")

	usage := func(w io.Writer) {
		printFlagUsage(w, "rift http <local-addr> --server <ip:port> --subdomain <name> --ca <crt> --cert <crt> --key <key> [--headless] [--metrics-addr <ip:port>] [--redact-headers=true]", fs)
	}

	pos, err := parseFlagsWithPositional(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		usage(stderr)
		return 2
	}

	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		_, _ = fmt.Fprintln(stderr, "error: exactly one positional <local-addr> argument is required")
		usage(stderr)
		return 2
	}
	localAddr := pos[0]

	if strings.TrimSpace(serverAddr) == "" ||
		strings.TrimSpace(subdomain) == "" ||
		strings.TrimSpace(caPath) == "" ||
		strings.TrimSpace(certPath) == "" ||
		strings.TrimSpace(keyPath) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --server, --subdomain, --ca, --cert, and --key are required")
		usage(stderr)
		return 2
	}

	return executeClient(clientRunOpts{
		Mode:                   "http",
		LocalAddr:              localAddr,
		ServerAddr:             serverAddr,
		Subdomain:              subdomain,
		CAPath:                 caPath,
		CertPath:               certPath,
		KeyPath:                keyPath,
		Headless:               headless,
		MetricsAddr:            metricsAddr,
		DisableHeaderRedaction: !redactHeaders,
	}, stdout, stderr)
}

func runTCP(args []string, stdout, stderr io.Writer) int {
	var (
		serverAddr  string
		remotePort  int
		caPath      string
		certPath    string
		keyPath     string
		headless    bool
		metricsAddr string
	)

	fs := newFlagSet("rift tcp")
	fs.StringVar(&serverAddr, "server", "", "Server mTLS control address (required)")
	fs.IntVar(&remotePort, "remote-port", 0, "Remote TCP port to request on server (0 = ephemeral)")
	fs.StringVar(&caPath, "ca", "", "Path to CA certificate PEM (required)")
	fs.StringVar(&certPath, "cert", "", "Path to client certificate PEM (required)")
	fs.StringVar(&keyPath, "key", "", "Path to client private key PEM (required)")
	fs.BoolVar(&headless, "headless", false, "Run in headless JSON logging mode without TUI")
	fs.StringVar(&metricsAddr, "metrics-addr", "", "Optional Prometheus /metrics listener address")

	usage := func(w io.Writer) {
		printFlagUsage(w, "rift tcp <local-addr> --server <ip:port> [--remote-port <port>] --ca <crt> --cert <crt> --key <key> [--headless] [--metrics-addr <ip:port>]", fs)
	}

	pos, err := parseFlagsWithPositional(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		usage(stderr)
		return 2
	}

	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		_, _ = fmt.Fprintln(stderr, "error: exactly one positional <local-addr> argument is required")
		usage(stderr)
		return 2
	}
	localAddr := pos[0]

	if strings.TrimSpace(serverAddr) == "" ||
		strings.TrimSpace(caPath) == "" ||
		strings.TrimSpace(certPath) == "" ||
		strings.TrimSpace(keyPath) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --server, --ca, --cert, and --key are required")
		usage(stderr)
		return 2
	}

	if remotePort < 0 || remotePort > 65535 {
		_, _ = fmt.Fprintf(stderr, "error: --remote-port must be between 0 and 65535 (got %d)\n", remotePort)
		usage(stderr)
		return 2
	}

	return executeClient(clientRunOpts{
		Mode:        "tcp",
		LocalAddr:   localAddr,
		ServerAddr:  serverAddr,
		RemotePort:  remotePort,
		CAPath:      caPath,
		CertPath:    certPath,
		KeyPath:     keyPath,
		Headless:    headless,
		MetricsAddr: metricsAddr,
	}, stdout, stderr)
}

type clientRunOpts struct {
	Mode                   string
	LocalAddr              string
	ServerAddr             string
	Subdomain              string
	RemotePort             int
	CAPath                 string
	CertPath               string
	KeyPath                string
	Headless               bool
	MetricsAddr            string
	DisableHeaderRedaction bool
}

func executeClient(opts clientRunOpts, stdout, stderr io.Writer) int {
	tlsCfg, err := pki.ClientTLSConfigFromFiles(
		opts.CAPath,
		opts.CertPath,
		opts.KeyPath,
		serverNameFromAddr(opts.ServerAddr),
	)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: load client TLS config: %v\n", err)
		return 1
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if opts.Headless {
		return runClientHeadless(sigCtx, opts, tlsCfg, stdout, stderr)
	}
	return runClientTUI(sigCtx, opts, tlsCfg, stderr)
}

func runClientHeadless(ctx context.Context, opts clientRunOpts, tlsCfg *tls.Config, stdout, stderr io.Writer) int {
	logger := slog.New(slog.NewJSONHandler(stdout, nil))

	var insp *inspector.Inspector
	if opts.Mode == "http" {
		insp = inspector.New(0, 0)
		defer func() { _ = insp.Close() }()
		insp.Subscribe(func(e inspector.Entry) {
			logger.Info(
				"http transaction",
				"id", e.ID,
				"method", e.Method,
				"host", e.Host,
				"path", e.Path,
				"status", e.StatusCode,
				"duration_ms", e.Duration.Milliseconds(),
				"bytes_in", e.BytesIn,
				"bytes_out", e.BytesOut,
				"bypassed", e.Bypassed,
			)
		})
	}

	cli, err := client.New(client.Config{
		ServerAddr:             opts.ServerAddr,
		LocalAddr:              opts.LocalAddr,
		Mode:                   opts.Mode,
		Subdomain:              opts.Subdomain,
		RemotePort:             opts.RemotePort,
		TLSConfig:              tlsCfg,
		Inspector:              insp,
		DisableHeaderRedaction: opts.DisableHeaderRedaction,
		MetricsAddr:            opts.MetricsAddr,
		Logger:                 logger,
		OnStatus: func(ev client.StatusEvent) {
			attrs := []any{
				"status", string(ev.Status),
				"endpoint", ev.AssignedEndpoint,
				"session_id", ev.SessionID,
				"reconnects", ev.Reconnects,
				"active_sockets", ev.ActiveSockets,
			}
			if ev.Err != nil {
				attrs = append(attrs, "error", ev.Err.Error())
				logger.Warn("tunnel status", attrs...)
				return
			}
			logger.Info("tunnel status", attrs...)
		},
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: create client: %v\n", err)
		return 1
	}

	if err := cli.Run(ctx); err != nil {
		logger.Error("client stopped with error", "error", err)
		return 1
	}

	logger.Info("rift client stopped")
	return 0
}

func runClientTUI(sigCtx context.Context, opts clientRunOpts, tlsCfg *tls.Config, stderr io.Writer) int {
	tuiCtx, tuiCancel := context.WithCancel(sigCtx)
	defer tuiCancel()

	var insp *inspector.Inspector
	if opts.Mode == "http" {
		insp = inspector.New(0, 0)
		defer func() { _ = insp.Close() }()
	}

	var cli *client.Client
	onReplay := func(entry inspector.Entry) tea.Cmd {
		return func() tea.Msg {
			if cli == nil {
				return tui.ReplayResultMsg{Err: errors.New("client not initialized")}
			}
			replayed, err := cli.Replay(tuiCtx, entry)
			return tui.ReplayResultMsg{Entry: replayed, Err: err}
		}
	}
	onClear := func() {
		if insp != nil {
			insp.Clear()
		}
	}

	model := tui.NewModel(tui.SessionInfo{
		Status:    tui.StatusReconnecting,
		LocalAddr: opts.LocalAddr,
	}, onReplay, onClear)

	p := tea.NewProgram(model, tea.WithContext(tuiCtx))

	if insp != nil {
		insp.Subscribe(func(e inspector.Entry) {
			p.Send(tui.EntryMsg{Entry: e})
			p.Send(tui.StatsMsg{Stats: insp.Stats()})
		})
	}

	var err error
	cli, err = client.New(client.Config{
		ServerAddr:             opts.ServerAddr,
		LocalAddr:              opts.LocalAddr,
		Mode:                   opts.Mode,
		Subdomain:              opts.Subdomain,
		RemotePort:             opts.RemotePort,
		TLSConfig:              tlsCfg,
		Inspector:              insp,
		DisableHeaderRedaction: opts.DisableHeaderRedaction,
		MetricsAddr:            opts.MetricsAddr,
		Logger:                 slog.New(slog.NewJSONHandler(io.Discard, nil)),
		OnStatus: func(ev client.StatusEvent) {
			p.Send(tui.StatusMsg{
				Info: tui.SessionInfo{
					Status:         string(ev.Status),
					PublicEndpoint: ev.AssignedEndpoint,
					LocalAddr:      opts.LocalAddr,
					Reconnects:     ev.Reconnects,
					ActiveSockets:  ev.ActiveSockets,
				},
			})
		},
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: create client: %v\n", err)
		return 1
	}

	var (
		clientErr error
		wg        sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		clientErr = cli.Run(tuiCtx)
		if clientErr != nil && tuiCtx.Err() == nil {
			p.Quit()
		}
	}()

	_, runErr := p.Run()
	tuiCancel()
	wg.Wait()

	if clientErr != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", clientErr)
		return 1
	}
	if runErr != nil && sigCtx.Err() == nil && !errors.Is(runErr, tea.ErrProgramKilled) {
		_, _ = fmt.Fprintf(stderr, "error: tui: %v\n", runErr)
		return 1
	}
	return 0
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseSimpleFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, usage func(io.Writer)) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(stdout)
			return 0, false
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		usage(stderr)
		return 2, false
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "error: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		usage(stderr)
		return 2, false
	}
	return 0, true
}

// parseFlagsWithPositional parses flags and positional arguments in any order
// (for example, `rift http <local-addr> --server ...` or `rift http --server ... <local-addr>`).
func parseFlagsWithPositional(fs *flag.FlagSet, args []string) ([]string, error) {
	var positionals []string
	remaining := args

	for len(remaining) > 0 {
		if err := fs.Parse(remaining); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}

		consumed := len(remaining) - len(rest)
		if consumed > 0 && remaining[consumed-1] == "--" {
			positionals = append(positionals, rest...)
			break
		}

		positionals = append(positionals, rest[0])
		remaining = rest[1:]
	}

	return positionals, nil
}

func parseSANs(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func serverNameFromAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		trimmed := strings.TrimSpace(addr)
		if trimmed == "" {
			return defaultBaseDomain
		}
		return trimmed
	}
	if strings.TrimSpace(host) == "" {
		return defaultBaseDomain
	}
	return host
}

func printRootUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `rift — Multiplexed L4/L7 reverse tunnel over mTLS 1.3 and yamux

Usage:
  rift <command> [arguments]

Commands:
  pki     Manage local Ed25519 CA and certificates (init, issue)
  serve   Start the rift edge server (control mTLS, HTTP/WS, TCP)
  http    Expose a local HTTP/WebSocket service via the L7 proxy
  tcp     Expose a local TCP service via an L4 port

Run 'rift <command> --help' for command-specific flags.
`)
}

func printPKIUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `Usage:
  rift pki <subcommand> [flags]

Subcommands:
  init    Initialize a root Ed25519 CA (ca.crt, ca.key)
  issue   Issue a server or client certificate signed by the CA

Run 'rift pki <subcommand> --help' for details.
`)
}

func printFlagUsage(w io.Writer, synopsis string, fs *flag.FlagSet) {
	_, _ = fmt.Fprintf(w, "Usage:\n  %s\n\nFlags:\n", synopsis)
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(io.Discard)
}
