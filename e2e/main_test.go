package e2e

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/Jrgil20/rift/internal/client"
	"github.com/Jrgil20/rift/internal/mux"
	"github.com/Jrgil20/rift/internal/pki"
	"github.com/Jrgil20/rift/internal/server"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func mustBundleAndTLS(t *testing.T, clientCNs ...string) (*pki.EphemeralBundle, *tls.Config) {
	t.Helper()

	bundle, err := pki.NewEphemeralBundle(clientCNs...)
	if err != nil {
		t.Fatalf("NewEphemeralBundle: %v", err)
	}
	srvTLS, err := pki.ServerTLSConfig(bundle.CAPEM, bundle.Server.CertPEM, bundle.Server.KeyPEM)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	return bundle, srvTLS
}

func mustClientTLS(t *testing.T, bundle *pki.EphemeralBundle, cn string) *tls.Config {
	t.Helper()

	pair, ok := bundle.Clients[cn]
	if !ok {
		t.Fatalf("missing client certificate for CN %q", cn)
	}
	cliTLS, err := pki.ClientTLSConfig(bundle.CAPEM, pair.CertPEM, pair.KeyPEM, "localhost")
	if err != nil {
		t.Fatalf("ClientTLSConfig(%q): %v", cn, err)
	}
	return cliTLS
}

func startE2EServer(t *testing.T, cfg server.Config) *server.Server {
	t.Helper()

	if cfg.ControlAddr == "" {
		cfg.ControlAddr = "127.0.0.1:0"
	}
	if cfg.BaseDomain == "" {
		cfg.BaseDomain = "localhost"
	}

	srv, err := server.New(cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			t.Errorf("server.Shutdown: %v", err)
		}
	})
	return srv
}

type runningClient struct {
	client   *client.Client
	statusCh <-chan client.StatusEvent
	cancel   context.CancelFunc
	done     <-chan error
}

func startE2EClient(t *testing.T, cfg client.Config) *runningClient {
	t.Helper()

	statusCh := make(chan client.StatusEvent, 64)
	origOnStatus := cfg.OnStatus
	cfg.OnStatus = func(ev client.StatusEvent) {
		if origOnStatus != nil {
			origOnStatus(ev)
		}
		select {
		case statusCh <- ev:
		default:
		}
	}

	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = 20 * time.Millisecond
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 100 * time.Millisecond
	}
	if cfg.MuxOptions == (mux.Options{}) {
		cfg.MuxOptions = mux.DefaultOptions()
	}

	cli, err := client.New(cfg)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cli.Run(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		select {
		case runErr := <-done:
			if runErr != nil {
				t.Errorf("client.Run exited with error: %v", runErr)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for client.Run to exit")
		}
	})

	return &runningClient{
		client:   cli,
		statusCh: statusCh,
		cancel:   cancel,
		done:     done,
	}
}

func waitForStatus(t *testing.T, ch <-chan client.StatusEvent, timeout time.Duration, pred func(client.StatusEvent) bool) client.StatusEvent {
	t.Helper()

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()

	for {
		select {
		case ev := <-ch:
			if pred(ev) {
				return ev
			}
		case <-deadline.C:
			t.Fatalf("timed out after %v waiting for matching client status event", timeout)
			return client.StatusEvent{}
		}
	}
}
