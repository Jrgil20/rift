package pki

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func parseCAPool(caPEM []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: failed to parse CA certificate PEM", ErrInvalidCA)
	}
	return pool, nil
}

// ServerTLSConfig builds a strict mTLS 1.3 server configuration trusting only caPEM.
func ServerTLSConfig(caPEM, certPEM, keyPEM []byte) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("pki: load server key pair: %w", err)
	}

	caPool, err := parseCAPool(caPEM)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	}, nil
}

// ServerTLSConfigFromFiles reads CA, certificate, and key files and returns a server mTLS 1.3 config.
func ServerTLSConfigFromFiles(caPath, certPath, keyPath string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(filepath.Clean(caPath)) //nolint:gosec // Caller-specified CA file path.
	if err != nil {
		return nil, fmt.Errorf("pki: read CA file: %w", err)
	}
	certPEM, err := os.ReadFile(filepath.Clean(certPath)) //nolint:gosec // Caller-specified certificate file path.
	if err != nil {
		return nil, fmt.Errorf("pki: read server certificate file: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Clean(keyPath)) //nolint:gosec // Caller-specified key file path.
	if err != nil {
		return nil, fmt.Errorf("pki: read server key file: %w", err)
	}

	return ServerTLSConfig(caPEM, certPEM, keyPEM)
}

// ClientTLSConfig builds a strict mTLS 1.3 client configuration trusting only caPEM.
func ClientTLSConfig(caPEM, certPEM, keyPEM []byte, serverName string) (*tls.Config, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("pki: load client key pair: %w", err)
	}

	caPool, err := parseCAPool(caPEM)
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      caPool,
		ServerName:   serverName,
	}, nil
}

// ClientTLSConfigFromFiles reads CA, certificate, and key files and returns a client mTLS 1.3 config.
func ClientTLSConfigFromFiles(caPath, certPath, keyPath, serverName string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(filepath.Clean(caPath)) //nolint:gosec // Caller-specified CA file path.
	if err != nil {
		return nil, fmt.Errorf("pki: read CA file: %w", err)
	}
	certPEM, err := os.ReadFile(filepath.Clean(certPath)) //nolint:gosec // Caller-specified certificate file path.
	if err != nil {
		return nil, fmt.Errorf("pki: read client certificate file: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Clean(keyPath)) //nolint:gosec // Caller-specified key file path.
	if err != nil {
		return nil, fmt.Errorf("pki: read client key file: %w", err)
	}

	return ClientTLSConfig(caPEM, certPEM, keyPEM, serverName)
}

// ExtractClientCN extracts the authenticated client's Common Name from the first verified chain.
func ExtractClientCN(state tls.ConnectionState) (string, error) {
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return "", fmt.Errorf("%w: no verified client certificate chain", ErrEmptyCN)
	}
	cn := state.VerifiedChains[0][0].Subject.CommonName
	if strings.TrimSpace(cn) == "" {
		return "", ErrEmptyCN
	}
	return cn, nil
}
