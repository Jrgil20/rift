package acl_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Jrgil20/rift/internal/acl"
)

func TestAllowAll(t *testing.T) {
	eng := acl.NewAllowAll()

	httpCases := []struct {
		name          string
		cn            string
		subdomain     string
		activeTunnels int
		wantErr       error
	}{
		{name: "valid http", cn: "client-a", subdomain: "api", activeTunnels: 0, wantErr: nil},
		{name: "high active tunnels", cn: "client-b", subdomain: "core-web", activeTunnels: 100, wantErr: nil},
		{name: "empty cn", cn: "", subdomain: "api", activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "empty subdomain", cn: "client-a", subdomain: "", activeTunnels: 0, wantErr: acl.ErrUnauthorized},
	}

	for _, tc := range httpCases {
		t.Run("HTTP/"+tc.name, func(t *testing.T) {
			err := eng.AllowHTTP(tc.cn, tc.subdomain, tc.activeTunnels)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AllowHTTP(%q, %q, %d) = %v, want %v", tc.cn, tc.subdomain, tc.activeTunnels, err, tc.wantErr)
			}
		})
	}

	tcpCases := []struct {
		name          string
		cn            string
		port          int
		activeTunnels int
		wantErr       error
	}{
		{name: "port 0", cn: "client-a", port: 0, activeTunnels: 0, wantErr: nil},
		{name: "port 9000", cn: "client-a", port: 9000, activeTunnels: 10, wantErr: nil},
		{name: "port 65535", cn: "client-a", port: 65535, activeTunnels: 0, wantErr: nil},
		{name: "empty cn", cn: "", port: 9000, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "negative port", cn: "client-a", port: -1, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "port too high", cn: "client-a", port: 65536, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
	}

	for _, tc := range tcpCases {
		t.Run("TCP/"+tc.name, func(t *testing.T) {
			err := eng.AllowTCP(tc.cn, tc.port, tc.activeTunnels)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AllowTCP(%q, %d, %d) = %v, want %v", tc.cn, tc.port, tc.activeTunnels, err, tc.wantErr)
			}
		})
	}
}

func TestRestrictedPermissionMatrix(t *testing.T) {
	const policyYAML = `
rules:
  - cn: "service-backend"
    allowed_subdomains: ["api", "core-*"]
    allowed_tcp_ports: [9000, "9005-9010", "9020"]
    max_tunnels: 2
  - cn: "unlimited-tcp"
    allowed_tcp_ports: [0, "65534-65535"]
    max_tunnels: 0
  - cn: "wildcard-all"
    allowed_subdomains: ["*"]
    max_tunnels: 1
`
	eng, err := acl.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}

	httpMatrix := []struct {
		name          string
		cn            string
		subdomain     string
		activeTunnels int
		wantErr       error
	}{
		{name: "unknown cn", cn: "unknown-client", subdomain: "api", activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "empty cn", cn: "", subdomain: "api", activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "empty subdomain rejected even with wildcard", cn: "wildcard-all", subdomain: "", activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "exact subdomain allowed", cn: "service-backend", subdomain: "api", activeTunnels: 0, wantErr: nil},
		{name: "exact subdomain partial mismatch denied", cn: "service-backend", subdomain: "api-v2", activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "wildcard prefix match", cn: "service-backend", subdomain: "core-api", activeTunnels: 1, wantErr: nil},
		{name: "wildcard prefix match empty suffix", cn: "service-backend", subdomain: "core-", activeTunnels: 0, wantErr: nil},
		{name: "wildcard prefix reject", cn: "service-backend", subdomain: "other-api", activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "max tunnels reached", cn: "service-backend", subdomain: "api", activeTunnels: 2, wantErr: acl.ErrMaxTunnelsExceeded},
		{name: "max tunnels exceeded", cn: "service-backend", subdomain: "core-api", activeTunnels: 3, wantErr: acl.ErrMaxTunnelsExceeded},
		{name: "no subdomains configured", cn: "unlimited-tcp", subdomain: "api", activeTunnels: 0, wantErr: acl.ErrUnauthorized},
	}

	for _, tc := range httpMatrix {
		t.Run("HTTP/"+tc.name, func(t *testing.T) {
			err := eng.AllowHTTP(tc.cn, tc.subdomain, tc.activeTunnels)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AllowHTTP(%q, %q, %d) = %v, want %v", tc.cn, tc.subdomain, tc.activeTunnels, err, tc.wantErr)
			}
		})
	}

	tcpMatrix := []struct {
		name          string
		cn            string
		port          int
		activeTunnels int
		wantErr       error
	}{
		{name: "unknown cn", cn: "unknown-client", port: 9000, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "exact int port allowed", cn: "service-backend", port: 9000, activeTunnels: 0, wantErr: nil},
		{name: "single string port allowed", cn: "service-backend", port: 9020, activeTunnels: 0, wantErr: nil},
		{name: "unlisted port denied", cn: "service-backend", port: 9001, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "range lower bound allowed", cn: "service-backend", port: 9005, activeTunnels: 0, wantErr: nil},
		{name: "range middle allowed", cn: "service-backend", port: 9007, activeTunnels: 1, wantErr: nil},
		{name: "range upper bound allowed", cn: "service-backend", port: 9010, activeTunnels: 0, wantErr: nil},
		{name: "below range denied", cn: "service-backend", port: 9004, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "above range denied", cn: "service-backend", port: 9011, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "max tunnels reached", cn: "service-backend", port: 9000, activeTunnels: 2, wantErr: acl.ErrMaxTunnelsExceeded},
		{name: "port 0 explicitly allowed", cn: "unlimited-tcp", port: 0, activeTunnels: 50, wantErr: nil},
		{name: "port 65535 allowed and unlimited tunnels", cn: "unlimited-tcp", port: 65535, activeTunnels: 999, wantErr: nil},
		{name: "negative port denied", cn: "unlimited-tcp", port: -1, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "port > 65535 denied", cn: "unlimited-tcp", port: 65536, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
		{name: "no tcp ports configured", cn: "wildcard-all", port: 9000, activeTunnels: 0, wantErr: acl.ErrUnauthorized},
	}

	for _, tc := range tcpMatrix {
		t.Run("TCP/"+tc.name, func(t *testing.T) {
			err := eng.AllowTCP(tc.cn, tc.port, tc.activeTunnels)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AllowTCP(%q, %d, %d) = %v, want %v", tc.cn, tc.port, tc.activeTunnels, err, tc.wantErr)
			}
		})
	}
}

func TestNilAndEmptyEngine(t *testing.T) {
	var nilEng *acl.Engine
	if err := nilEng.AllowHTTP("a", "api", 0); !errors.Is(err, acl.ErrUnauthorized) {
		t.Fatalf("nil AllowHTTP = %v, want ErrUnauthorized", err)
	}
	if err := nilEng.AllowTCP("a", 9000, 0); !errors.Is(err, acl.ErrUnauthorized) {
		t.Fatalf("nil AllowTCP = %v, want ErrUnauthorized", err)
	}

	for _, raw := range []string{"", "rules: []\n"} {
		eng, err := acl.Parse([]byte(raw))
		if err != nil {
			t.Fatalf("Parse(%q) unexpected error: %v", raw, err)
		}
		if err := eng.AllowHTTP("a", "api", 0); !errors.Is(err, acl.ErrUnauthorized) {
			t.Fatalf("empty engine AllowHTTP = %v, want ErrUnauthorized", err)
		}
		if err := eng.AllowTCP("a", 9000, 0); !errors.Is(err, acl.ErrUnauthorized) {
			t.Fatalf("empty engine AllowTCP = %v, want ErrUnauthorized", err)
		}
	}
}

func TestParseInvalidConfigs(t *testing.T) {
	invalidCases := []struct {
		name string
		yaml string
	}{
		{
			name: "malformed yaml",
			yaml: "rules: [{{",
		},
		{
			name: "unknown top-level field",
			yaml: "unknown_key: true\nrules: []\n",
		},
		{
			name: "unknown rule field",
			yaml: "rules:\n  - cn: a\n    alowed_subdomains: [api]\n",
		},
		{
			name: "multiple yaml documents",
			yaml: "rules: []\n---\nrules: []\n",
		},
		{
			name: "empty cn",
			yaml: "rules:\n  - cn: \"\"\n",
		},
		{
			name: "whitespace cn",
			yaml: "rules:\n  - cn: \"   \"\n",
		},
		{
			name: "duplicate cn",
			yaml: "rules:\n  - cn: dup\n  - cn: dup\n",
		},
		{
			name: "negative max_tunnels",
			yaml: "rules:\n  - cn: a\n    max_tunnels: -1\n",
		},
		{
			name: "empty subdomain pattern",
			yaml: "rules:\n  - cn: a\n    allowed_subdomains: [\"\"]\n",
		},
		{
			name: "invalid glob pattern",
			yaml: "rules:\n  - cn: a\n    allowed_subdomains: [\"core-[\"]\n",
		},
		{
			name: "negative int port",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [-1]\n",
		},
		{
			name: "int port above 65535",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [65536]\n",
		},
		{
			name: "string port above 65535",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [\"65536\"]\n",
		},
		{
			name: "range inverted",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [\"9010-9005\"]\n",
		},
		{
			name: "range out of bounds",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [\"9000-70000\"]\n",
		},
		{
			name: "range negative start",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [\"-9000\"]\n",
		},
		{
			name: "range too many dashes",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [\"9000-9005-9010\"]\n",
		},
		{
			name: "range non numeric",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [\"abc-def\"]\n",
		},
		{
			name: "empty string port",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [\"\"]\n",
		},
		{
			name: "float port",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [9000.5]\n",
		},
		{
			name: "bool port",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [true]\n",
		},
		{
			name: "sequence port",
			yaml: "rules:\n  - cn: a\n    allowed_tcp_ports: [[9000]]\n",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := acl.Parse([]byte(tc.yaml))
			if !errors.Is(err, acl.ErrInvalidConfig) {
				t.Fatalf("Parse(%s) err = %v, want ErrInvalidConfig", tc.name, err)
			}
		})
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "acl.yaml")

	content := []byte(`rules:
  - cn: "edge-agent"
    allowed_subdomains: ["app", "svc-*"]
    allowed_tcp_ports: [9000, "9005-9010"]
    max_tunnels: 3
`)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	eng, err := acl.LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile() unexpected error: %v", err)
	}

	if err := eng.AllowHTTP("edge-agent", "svc-auth", 0); err != nil {
		t.Fatalf("AllowHTTP() unexpected error: %v", err)
	}
	if err := eng.AllowTCP("edge-agent", 9007, 2); err != nil {
		t.Fatalf("AllowTCP() unexpected error: %v", err)
	}
	if err := eng.AllowTCP("edge-agent", 9007, 3); !errors.Is(err, acl.ErrMaxTunnelsExceeded) {
		t.Fatalf("AllowTCP() err = %v, want ErrMaxTunnelsExceeded", err)
	}

	if _, err := acl.LoadFile(filepath.Join(dir, "missing.yaml")); !errors.Is(err, acl.ErrInvalidConfig) {
		t.Fatalf("LoadFile(missing) err = %v, want ErrInvalidConfig", err)
	}
}

func TestACLSubdomainNormalizationAndLabelWildcards(t *testing.T) {
	const policyYAML = `
rules:
  - cn: "upper-client"
    allowed_subdomains: ["API", "CORE-*", "*.APP"]
    max_tunnels: 5
  - cn: "single-wildcard"
    allowed_subdomains: ["*"]
    max_tunnels: 5
`
	eng, err := acl.Parse([]byte(policyYAML))
	if err != nil {
		t.Fatalf("Parse() unexpected error: %v", err)
	}

	cases := []struct {
		name      string
		cn        string
		subdomain string
		wantErr   error
	}{
		{name: "uppercase exact rule matches lowercase", cn: "upper-client", subdomain: "api", wantErr: nil},
		{name: "uppercase wildcard rule matches lowercase", cn: "upper-client", subdomain: "core-api", wantErr: nil},
		{name: "core-* rejects cross-label dot", cn: "upper-client", subdomain: "core-api.evil", wantErr: acl.ErrUnauthorized},
		{name: "multi-label wildcard matches single prefix label", cn: "upper-client", subdomain: "v1.app", wantErr: nil},
		{name: "multi-label wildcard rejects nested prefix labels", cn: "upper-client", subdomain: "a.b.app", wantErr: acl.ErrUnauthorized},
		{name: "multi-label wildcard rejects bare suffix", cn: "upper-client", subdomain: "app", wantErr: acl.ErrUnauthorized},
		{name: "single * matches single label", cn: "single-wildcard", subdomain: "service", wantErr: nil},
		{name: "single * rejects multi-label subdomain", cn: "single-wildcard", subdomain: "service.evil", wantErr: acl.ErrUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := eng.AllowHTTP(tc.cn, tc.subdomain, 0)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AllowHTTP(%q, %q) = %v, want %v", tc.cn, tc.subdomain, err, tc.wantErr)
			}
		})
	}
}
