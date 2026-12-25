package pki_test

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Jrgil20/rift/internal/pki"
)

// assertPrivateKeyPerm verifies POSIX 0600 permissions on private key files.
// Windows does not expose Unix mode bits through os.FileMode (it reports 0666);
// key files there rely on NTFS ACLs inherited from the parent directory.
func assertPrivateKeyPerm(t *testing.T, path string, info os.FileInfo) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s perm = %o, want 0600", filepath.Base(path), info.Mode().Perm())
	}
}

type handshakeResult struct {
	state tls.ConnectionState
	err   error
}

func startTLSServer(t *testing.T, serverCfg *tls.Config) (addr string, resCh <-chan handshakeResult, shutdown func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}

	ch := make(chan handshakeResult, 1)
	done := make(chan struct{})

	go func() {
		defer close(done)
		rawConn, err := ln.Accept()
		if err != nil {
			ch <- handshakeResult{err: err}
			return
		}
		defer func() { _ = rawConn.Close() }()

		tlsConn := tls.Server(rawConn, serverCfg)
		_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			ch <- handshakeResult{err: err}
			return
		}
		state := tlsConn.ConnectionState()
		// Send a single byte so client reads after TLS 1.3 handshake alert processing.
		_, _ = tlsConn.Write([]byte{1})
		ch <- handshakeResult{state: state}
	}()

	return ln.Addr().String(), ch, func() {
		_ = ln.Close()
		<-done
	}
}

func dialAndVerifyClient(t *testing.T, addr string, clientCfg *tls.Config) error {
	t.Helper()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, clientCfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1)
	_, err = io.ReadFull(conn, buf)
	return err
}

func TestGateF1_ValidClientHandshakeAndTLS13(t *testing.T) {
	bundle, err := pki.NewEphemeralBundle("alpha-service")
	if err != nil {
		t.Fatalf("NewEphemeralBundle: %v", err)
	}

	serverCfg, err := pki.ServerTLSConfig(bundle.CAPEM, bundle.Server.CertPEM, bundle.Server.KeyPEM)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}

	clientPair, ok := bundle.Clients["alpha-service"]
	if !ok {
		t.Fatalf("missing alpha-service client cert")
	}
	clientCfg, err := pki.ClientTLSConfig(bundle.CAPEM, clientPair.CertPEM, clientPair.KeyPEM, "localhost")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	addr, resCh, shutdown := startTLSServer(t, serverCfg)
	defer shutdown()

	if err := dialAndVerifyClient(t, addr, clientCfg); err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}

	res := <-resCh
	if res.err != nil {
		t.Fatalf("server handshake failed: %v", res.err)
	}
	if res.state.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version = %#x, want %#x (TLS 1.3)", res.state.Version, tls.VersionTLS13)
	}

	cn, err := pki.ExtractClientCN(res.state)
	if err != nil {
		t.Fatalf("ExtractClientCN: %v", err)
	}
	if cn != "alpha-service" {
		t.Fatalf("ExtractClientCN = %q, want %q", cn, "alpha-service")
	}
}

func TestGateF1_NoClientCertRejected(t *testing.T) {
	bundle, err := pki.NewEphemeralBundle()
	if err != nil {
		t.Fatalf("NewEphemeralBundle: %v", err)
	}

	serverCfg, err := pki.ServerTLSConfig(bundle.CAPEM, bundle.Server.CertPEM, bundle.Server.KeyPEM)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(bundle.CAPEM) {
		t.Fatalf("failed to append CA PEM")
	}
	clientCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    caPool,
		ServerName: "localhost",
	}

	addr, resCh, shutdown := startTLSServer(t, serverCfg)
	defer shutdown()

	if err := dialAndVerifyClient(t, addr, clientCfg); err == nil {
		t.Fatalf("expected client error without client certificate, got nil")
	}

	res := <-resCh
	if res.err == nil {
		t.Fatalf("expected server handshake rejection without client certificate, got nil")
	}
}

func TestGateF1_UntrustedCAClientRejected(t *testing.T) {
	serverBundle, err := pki.NewEphemeralBundle()
	if err != nil {
		t.Fatalf("NewEphemeralBundle server: %v", err)
	}
	otherBundle, err := pki.NewEphemeralBundle("rogue-client")
	if err != nil {
		t.Fatalf("NewEphemeralBundle other: %v", err)
	}

	serverCfg, err := pki.ServerTLSConfig(serverBundle.CAPEM, serverBundle.Server.CertPEM, serverBundle.Server.KeyPEM)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}

	roguePair := otherBundle.Clients["rogue-client"]
	clientCfg, err := pki.ClientTLSConfig(serverBundle.CAPEM, roguePair.CertPEM, roguePair.KeyPEM, "localhost")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	addr, resCh, shutdown := startTLSServer(t, serverCfg)
	defer shutdown()

	if err := dialAndVerifyClient(t, addr, clientCfg); err == nil {
		t.Fatalf("expected client error with untrusted CA cert, got nil")
	}

	res := <-resCh
	if res.err == nil {
		t.Fatalf("expected server handshake rejection for untrusted CA cert, got nil")
	}
}

func TestGateF1_ExpiredClientCertRejected(t *testing.T) {
	bundle, err := pki.NewEphemeralBundle()
	if err != nil {
		t.Fatalf("NewEphemeralBundle: %v", err)
	}

	expiredPair, err := bundle.IssueClient("expired-client", -2*time.Hour)
	if err != nil {
		t.Fatalf("IssueClient expired: %v", err)
	}

	serverCfg, err := pki.ServerTLSConfig(bundle.CAPEM, bundle.Server.CertPEM, bundle.Server.KeyPEM)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	clientCfg, err := pki.ClientTLSConfig(bundle.CAPEM, expiredPair.CertPEM, expiredPair.KeyPEM, "localhost")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	addr, resCh, shutdown := startTLSServer(t, serverCfg)
	defer shutdown()

	if err := dialAndVerifyClient(t, addr, clientCfg); err == nil {
		t.Fatalf("expected client error with expired cert, got nil")
	}

	res := <-resCh
	if res.err == nil {
		t.Fatalf("expected server handshake rejection for expired cert, got nil")
	}
}

func TestGateF1_InitCAAndIssueCertFilesWithFromFiles(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "pki")
	if err := pki.InitCA(caDir); err != nil {
		t.Fatalf("InitCA: %v", err)
	}

	caCertPath := filepath.Join(caDir, "ca.crt")
	caKeyPath := filepath.Join(caDir, "ca.key")

	caKeyInfo, err := os.Stat(caKeyPath)
	if err != nil {
		t.Fatalf("stat ca.key: %v", err)
	}
	assertPrivateKeyPerm(t, caKeyPath, caKeyInfo)

	srvCertPath, srvKeyPath, err := pki.IssueCertFiles(caDir, "rift-server", "server", []string{"localhost", "127.0.0.1"}, "")
	if err != nil {
		t.Fatalf("IssueCertFiles server: %v", err)
	}
	srvKeyInfo, err := os.Stat(srvKeyPath)
	if err != nil {
		t.Fatalf("stat server key: %v", err)
	}
	assertPrivateKeyPerm(t, srvKeyPath, srvKeyInfo)

	outDir := filepath.Join(t.TempDir(), "clients")
	cliCertPath, cliKeyPath, err := pki.IssueCertFiles(caDir, "edge-node-1", "client", nil, outDir)
	if err != nil {
		t.Fatalf("IssueCertFiles client: %v", err)
	}
	cliKeyInfo, err := os.Stat(cliKeyPath)
	if err != nil {
		t.Fatalf("stat client key: %v", err)
	}
	assertPrivateKeyPerm(t, cliKeyPath, cliKeyInfo)

	serverCfg, err := pki.ServerTLSConfigFromFiles(caCertPath, srvCertPath, srvKeyPath)
	if err != nil {
		t.Fatalf("ServerTLSConfigFromFiles: %v", err)
	}
	clientCfg, err := pki.ClientTLSConfigFromFiles(caCertPath, cliCertPath, cliKeyPath, "127.0.0.1")
	if err != nil {
		t.Fatalf("ClientTLSConfigFromFiles: %v", err)
	}

	addr, resCh, shutdown := startTLSServer(t, serverCfg)
	defer shutdown()

	if err := dialAndVerifyClient(t, addr, clientCfg); err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}

	res := <-resCh
	if res.err != nil {
		t.Fatalf("server handshake failed: %v", res.err)
	}
	if res.state.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version = %#x, want TLS 1.3", res.state.Version)
	}
	cn, err := pki.ExtractClientCN(res.state)
	if err != nil {
		t.Fatalf("ExtractClientCN: %v", err)
	}
	if cn != "edge-node-1" {
		t.Fatalf("ExtractClientCN = %q, want %q", cn, "edge-node-1")
	}
}

func TestPKIValidationErrors(t *testing.T) {
	caCert, caKey, _, _, err := pki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if !caCert.IsCA || !caCert.BasicConstraintsValid {
		t.Fatalf("CA BasicConstraints not properly set")
	}
	if caCert.NotAfter.Sub(caCert.NotBefore) != pki.CAValidity {
		t.Fatalf("CA validity = %v, want %v", caCert.NotAfter.Sub(caCert.NotBefore), pki.CAValidity)
	}

	now := time.Now().UTC()
	if _, err := pki.IssueCert(caCert, caKey, "", "client", nil, now, now.Add(pki.CertValidity)); !errors.Is(err, pki.ErrEmptyCN) {
		t.Fatalf("empty CN err = %v, want ErrEmptyCN", err)
	}
	if _, err := pki.IssueCert(caCert, caKey, "node", "invalid", nil, now, now.Add(pki.CertValidity)); !errors.Is(err, pki.ErrInvalidCertType) {
		t.Fatalf("invalid type err = %v, want ErrInvalidCertType", err)
	}
	if _, err := pki.IssueCert(nil, caKey, "node", "client", nil, now, now.Add(pki.CertValidity)); !errors.Is(err, pki.ErrInvalidCA) {
		t.Fatalf("nil CA err = %v, want ErrInvalidCA", err)
	}
	if _, err := pki.ExtractClientCN(tls.ConnectionState{}); !errors.Is(err, pki.ErrEmptyCN) {
		t.Fatalf("empty ConnectionState err = %v, want ErrEmptyCN", err)
	}

	if _, _, _, err := pki.LoadCA(t.TempDir()); !errors.Is(err, pki.ErrInvalidCA) {
		t.Fatalf("missing CA files err = %v, want ErrInvalidCA", err)
	}

	bundle, err := pki.NewEphemeralBundle()
	if err != nil {
		t.Fatalf("NewEphemeralBundle default: %v", err)
	}
	if _, ok := bundle.Clients["client-1"]; !ok {
		t.Fatalf("expected default client-1 in NewEphemeralBundle()")
	}
	if _, err := bundle.IssueExpiredClient("expired-2"); err != nil {
		t.Fatalf("IssueExpiredClient: %v", err)
	}
}

func TestPKIHardenings(t *testing.T) {
	caCert, caKey, _, _, err := pki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	now := time.Now().UTC()

	invalidCNs := []struct {
		name string
		cn   string
	}{
		{name: "nul byte", cn: "node\x00evil"},
		{name: "newline", cn: "node\nevil"},
		{name: "carriage return", cn: "node\revil"},
		{name: "escape char", cn: "node\x1bevil"},
		{name: "del char", cn: "node\x7fevil"},
		{name: "leading space", cn: " node"},
		{name: "trailing space", cn: "node "},
		{name: "leading tab", cn: "\tnode"},
		{name: "trailing newline", cn: "node\n"},
	}

	for _, tc := range invalidCNs {
		t.Run("IssueCert/"+tc.name, func(t *testing.T) {
			_, err := pki.IssueCert(caCert, caKey, tc.cn, "client", nil, now, now.Add(pki.CertValidity))
			if !errors.Is(err, pki.ErrInvalidCN) {
				t.Fatalf("IssueCert(%q) err = %v, want ErrInvalidCN", tc.cn, err)
			}
		})

		t.Run("ExtractClientCN/"+tc.name, func(t *testing.T) {
			state := tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{
					{{Subject: pkix.Name{CommonName: tc.cn}}},
				},
			}
			_, err := pki.ExtractClientCN(state)
			if !errors.Is(err, pki.ErrInvalidCN) {
				t.Fatalf("ExtractClientCN(%q) err = %v, want ErrInvalidCN", tc.cn, err)
			}
		})
	}

	t.Run("ExtractClientCN/whitespace-only", func(t *testing.T) {
		state := tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{
				{{Subject: pkix.Name{CommonName: "   "}}},
			},
		}
		if _, err := pki.ExtractClientCN(state); !errors.Is(err, pki.ErrEmptyCN) {
			t.Fatalf("ExtractClientCN(\"   \") err = %v, want ErrEmptyCN", err)
		}
	})

	t.Run("IssueCert/invalid validity", func(t *testing.T) {
		if _, err := pki.IssueCert(caCert, caKey, "node", "client", nil, now, now); !errors.Is(err, pki.ErrInvalidValidity) {
			t.Fatalf("equal notBefore/notAfter err = %v, want ErrInvalidValidity", err)
		}
		if _, err := pki.IssueCert(caCert, caKey, "node", "client", nil, now, now.Add(-time.Minute)); !errors.Is(err, pki.ErrInvalidValidity) {
			t.Fatalf("notAfter before notBefore err = %v, want ErrInvalidValidity", err)
		}
		// Expired cert with notAfter > notBefore remains allowed.
		if _, err := pki.IssueCert(caCert, caKey, "expired-node", "client", nil, now.Add(-2*time.Hour), now.Add(-time.Hour)); err != nil {
			t.Fatalf("valid expired window unexpected err: %v", err)
		}
	})

	t.Run("KeyFilePermissionsEnforcedOnOverwrite", func(t *testing.T) {
		caDir := filepath.Join(t.TempDir(), "pki")
		if err := os.MkdirAll(caDir, 0o700); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		caKeyPath := filepath.Join(caDir, "ca.key")
		if err := os.WriteFile(caKeyPath, []byte("stale"), 0o644); err != nil {
			t.Fatalf("seed ca.key: %v", err)
		}
		if err := pki.InitCA(caDir); err != nil {
			t.Fatalf("InitCA: %v", err)
		}
		info, err := os.Stat(caKeyPath)
		if err != nil {
			t.Fatalf("stat ca.key: %v", err)
		}
		assertPrivateKeyPerm(t, caKeyPath, info)

		clientKeyPath := filepath.Join(caDir, "edge.key")
		if err := os.WriteFile(clientKeyPath, []byte("stale"), 0o644); err != nil {
			t.Fatalf("seed edge.key: %v", err)
		}
		if _, _, err := pki.IssueCertFiles(caDir, "edge", "client", nil, caDir); err != nil {
			t.Fatalf("IssueCertFiles: %v", err)
		}
		cinfo, err := os.Stat(clientKeyPath)
		if err != nil {
			t.Fatalf("stat edge.key: %v", err)
		}
		assertPrivateKeyPerm(t, clientKeyPath, cinfo)
	})
}
