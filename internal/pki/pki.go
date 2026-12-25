// Package pki implements a self-contained Ed25519 X.509 certificate authority,
// leaf certificate issuance, and ephemeral in-memory test bundles.
package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// CAValidity is the default lifetime for generated root CA certificates (5 years).
	CAValidity = 5 * 365 * 24 * time.Hour

	// CertValidity is the default lifetime for issued server and client certificates (1 year).
	CertValidity = 365 * 24 * time.Hour
)

var (
	// ErrInvalidCertType indicates an unsupported certificate type (must be "server" or "client").
	ErrInvalidCertType = errors.New("pki: invalid certificate type")

	// ErrEmptyCN indicates a missing or blank Common Name.
	ErrEmptyCN = errors.New("pki: empty common name")

	// ErrInvalidCN indicates a Common Name with control characters or leading/trailing whitespace.
	ErrInvalidCN = errors.New("pki: invalid common name")

	// ErrInvalidValidity indicates a certificate validity window where NotAfter is not after NotBefore.
	ErrInvalidValidity = errors.New("pki: invalid validity window")

	// ErrInvalidCA indicates a missing, malformed, or non-CA certificate or private key.
	ErrInvalidCA = errors.New("pki: invalid certificate authority")
)

func validateCN(cn string) error {
	if strings.TrimSpace(cn) == "" {
		return ErrEmptyCN
	}
	if strings.TrimSpace(cn) != cn {
		return fmt.Errorf("%w: leading or trailing whitespace", ErrInvalidCN)
	}
	for i := 0; i < len(cn); i++ {
		if cn[i] < 0x20 || cn[i] == 0x7f {
			return fmt.Errorf("%w: control character 0x%02x", ErrInvalidCN, cn[i])
		}
	}
	return nil
}

// CertPair holds PEM-encoded certificate and private key bytes.
type CertPair struct {
	CertPEM []byte
	KeyPEM  []byte
}

// EphemeralBundle holds an in-memory CA, server certificate, and client certificates for tests.
type EphemeralBundle struct {
	CAPEM   []byte
	CACert  *x509.Certificate
	CAKey   ed25519.PrivateKey
	Server  CertPair
	Clients map[string]CertPair
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("pki: generate serial number: %w", err)
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

func encodePrivateKeyPEM(key ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("pki: marshal private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// GenerateCA generates an Ed25519 key pair and a self-signed root X.509 CA certificate
// valid for CAValidity (5 years).
func GenerateCA() (caCert *x509.Certificate, caKey ed25519.PrivateKey, certPEM, keyPEM []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("pki: generate CA key: %w", err)
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, nil, nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "rift-ca",
			Organization: []string{"rift"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(CAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("pki: create CA certificate: %w", err)
	}

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("pki: parse generated CA certificate: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})
	keyPEM, err = encodePrivateKeyPEM(priv)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	return parsed, priv, certPEM, keyPEM, nil
}

// InitCA initializes a root CA in outDir, creating the directory with mode 0700
// and writing ca.crt (0644) and ca.key (0600).
func InitCA(outDir string) error {
	if strings.TrimSpace(outDir) == "" {
		return fmt.Errorf("pki: output directory is required")
	}

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return fmt.Errorf("pki: create CA directory: %w", err)
	}

	_, _, certPEM, keyPEM, err := GenerateCA()
	if err != nil {
		return err
	}

	certPath := filepath.Join(outDir, "ca.crt")
	keyPath := filepath.Join(outDir, "ca.key")

	//nolint:gosec // Public CA certificate is intentionally readable (0644).
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return fmt.Errorf("pki: write CA certificate: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("pki: write CA private key: %w", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return fmt.Errorf("pki: chmod CA private key: %w", err)
	}

	return nil
}

// LoadCA loads ca.crt and ca.key from caDir and validates that they form a valid Ed25519 CA.
func LoadCA(caDir string) (*x509.Certificate, ed25519.PrivateKey, []byte, error) {
	if strings.TrimSpace(caDir) == "" {
		return nil, nil, nil, fmt.Errorf("%w: empty CA directory", ErrInvalidCA)
	}

	certPath := filepath.Clean(filepath.Join(caDir, "ca.crt"))
	keyPath := filepath.Clean(filepath.Join(caDir, "ca.key"))

	certPEM, err := os.ReadFile(certPath) //nolint:gosec // Path is caller-specified CA directory.
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: read ca.crt: %w", ErrInvalidCA, err)
	}
	keyPEM, err := os.ReadFile(keyPath) //nolint:gosec // Path is caller-specified CA directory.
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: read ca.key: %w", ErrInvalidCA, err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		return nil, nil, nil, fmt.Errorf("%w: invalid certificate PEM", ErrInvalidCA)
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: parse ca.crt: %w", ErrInvalidCA, err)
	}
	if !caCert.BasicConstraintsValid || !caCert.IsCA {
		return nil, nil, nil, fmt.Errorf("%w: certificate is not a CA", ErrInvalidCA)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		return nil, nil, nil, fmt.Errorf("%w: invalid private key PEM", ErrInvalidCA)
	}
	rawKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: parse ca.key: %w", ErrInvalidCA, err)
	}
	caKey, ok := rawKey.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, nil, fmt.Errorf("%w: CA key is not Ed25519", ErrInvalidCA)
	}

	caPub, ok := caCert.PublicKey.(ed25519.PublicKey)
	if !ok || !caPub.Equal(caKey.Public()) {
		return nil, nil, nil, fmt.Errorf("%w: CA certificate and private key do not match", ErrInvalidCA)
	}

	return caCert, caKey, certPEM, nil
}

// IssueCert generates an Ed25519 leaf key pair and signs an X.509 certificate with the given CA.
// certType must be "server" or "client". SAN entries parsed by net.ParseIP are added as IPAddresses;
// all other non-empty entries are added as DNSNames.
func IssueCert(
	caCert *x509.Certificate,
	caKey ed25519.PrivateKey,
	cn, certType string,
	sans []string,
	notBefore, notAfter time.Time,
) (CertPair, error) {
	if caCert == nil || len(caKey) != ed25519.PrivateKeySize || !caCert.IsCA {
		return CertPair{}, ErrInvalidCA
	}
	if err := validateCN(cn); err != nil {
		return CertPair{}, err
	}
	if !notAfter.After(notBefore) {
		return CertPair{}, fmt.Errorf("%w: notAfter (%s) must be after notBefore (%s)", ErrInvalidValidity, notAfter, notBefore)
	}

	var extKeyUsage x509.ExtKeyUsage
	switch certType {
	case "server":
		extKeyUsage = x509.ExtKeyUsageServerAuth
	case "client":
		extKeyUsage = x509.ExtKeyUsageClientAuth
	default:
		return CertPair{}, fmt.Errorf("%w: %q", ErrInvalidCertType, certType)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return CertPair{}, fmt.Errorf("pki: generate leaf key: %w", err)
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return CertPair{}, err
	}

	var dnsNames []string
	var ipAddrs []net.IP
	for _, san := range sans {
		s := strings.TrimSpace(san)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		} else {
			dnsNames = append(dnsNames, s)
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{extKeyUsage},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return CertPair{}, fmt.Errorf("pki: sign certificate: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})
	keyPEM, err := encodePrivateKeyPEM(priv)
	if err != nil {
		return CertPair{}, err
	}

	return CertPair{
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

// IssueCertFiles loads the CA from caDir, issues a 1-year certificate for cn, and writes
// <cn>.crt (0644) and <cn>.key (0600) into outDir (defaulting to caDir if outDir is empty).
func IssueCertFiles(caDir, cn, certType string, sans []string, outDir string) (certPath, keyPath string, err error) {
	if err := validateCN(cn); err != nil {
		return "", "", err
	}
	if strings.ContainsAny(cn, "/\\") || cn == "." || cn == ".." {
		return "", "", fmt.Errorf("%w: invalid characters in CN %q", ErrEmptyCN, cn)
	}

	caCert, caKey, _, err := LoadCA(caDir)
	if err != nil {
		return "", "", err
	}

	if outDir == "" {
		outDir = caDir
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", "", fmt.Errorf("pki: create output directory: %w", err)
	}

	now := time.Now().UTC()
	pair, err := IssueCert(caCert, caKey, cn, certType, sans, now, now.Add(CertValidity))
	if err != nil {
		return "", "", err
	}

	certPath = filepath.Join(outDir, cn+".crt")
	keyPath = filepath.Join(outDir, cn+".key")

	//nolint:gosec // Public certificate is intentionally readable (0644).
	if err := os.WriteFile(certPath, pair.CertPEM, 0o644); err != nil {
		return "", "", fmt.Errorf("pki: write certificate: %w", err)
	}
	if err := os.WriteFile(keyPath, pair.KeyPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("pki: write private key: %w", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return "", "", fmt.Errorf("pki: chmod private key: %w", err)
	}

	return certPath, keyPath, nil
}

// NewEphemeralBundle creates an in-memory CA, a server certificate for localhost/127.0.0.1/::1,
// and client certificates for each CN in clientCNs (defaulting to "client-1" if none are provided).
func NewEphemeralBundle(clientCNs ...string) (*EphemeralBundle, error) {
	caCert, caKey, caPEM, _, err := GenerateCA()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	serverPair, err := IssueCert(
		caCert,
		caKey,
		"rift-server",
		"server",
		[]string{"localhost", "127.0.0.1", "::1"},
		now,
		now.Add(CertValidity),
	)
	if err != nil {
		return nil, err
	}

	if len(clientCNs) == 0 {
		clientCNs = []string{"client-1"}
	}

	clients := make(map[string]CertPair, len(clientCNs))
	for _, cn := range clientCNs {
		pair, err := IssueCert(caCert, caKey, cn, "client", nil, now, now.Add(CertValidity))
		if err != nil {
			return nil, err
		}
		clients[cn] = pair
	}

	return &EphemeralBundle{
		CAPEM:   caPEM,
		CACert:  caCert,
		CAKey:   caKey,
		Server:  serverPair,
		Clients: clients,
	}, nil
}

// IssueClient issues a client certificate signed by the bundle's CA with the requested validity.
// Negative or zero validity produces an already-expired certificate with a well-formed NotBefore < NotAfter window.
func (b *EphemeralBundle) IssueClient(cn string, validity time.Duration) (CertPair, error) {
	if b == nil {
		return CertPair{}, ErrInvalidCA
	}

	now := time.Now().UTC()
	var notBefore, notAfter time.Time
	if validity <= 0 {
		if validity == 0 {
			notAfter = now.Add(-time.Second)
		} else {
			notAfter = now.Add(validity)
		}
		notBefore = notAfter.Add(-CertValidity)
	} else {
		notBefore = now
		notAfter = now.Add(validity)
	}

	return IssueCert(b.CACert, b.CAKey, cn, "client", nil, notBefore, notAfter)
}

// IssueExpiredClient issues an already-expired client certificate signed by the bundle's CA.
func (b *EphemeralBundle) IssueExpiredClient(cn string) (CertPair, error) {
	return b.IssueClient(cn, -time.Hour)
}
