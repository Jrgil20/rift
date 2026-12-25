package acl

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	// ErrUnauthorized indicates that the client identity or requested resource is not permitted by the ACL.
	ErrUnauthorized = errors.New("acl: unauthorized")
	// ErrMaxTunnelsExceeded indicates that the client has reached its configured max_tunnels limit.
	ErrMaxTunnelsExceeded = errors.New("acl: max tunnels exceeded")
	// ErrInvalidConfig indicates that the ACL configuration YAML or file is malformed or invalid.
	ErrInvalidConfig = errors.New("acl: invalid config")
)

// PortRange represents an inclusive TCP port range [Min, Max].
type PortRange struct {
	Min int
	Max int
}

// UnmarshalYAML parses a PortRange from either a YAML integer (e.g. 9000)
// or a string representing a single port ("9000") or inclusive range ("9005-9010").
func (p *PortRange) UnmarshalYAML(value *yaml.Node) error {
	if value != nil && value.Kind == yaml.AliasNode {
		value = value.Alias
	}
	if value == nil || value.Kind != yaml.ScalarNode {
		return fmt.Errorf("%w: port range must be an integer or string", ErrInvalidConfig)
	}

	switch value.Tag {
	case "!!int":
		var port int
		if err := value.Decode(&port); err != nil {
			return fmt.Errorf("%w: invalid port %q: %w", ErrInvalidConfig, value.Value, err)
		}
		if port < 0 || port > 65535 {
			return fmt.Errorf("%w: port %d out of range [0, 65535]", ErrInvalidConfig, port)
		}
		p.Min = port
		p.Max = port
		return nil
	case "!!str":
		raw := strings.TrimSpace(value.Value)
		if raw == "" {
			return fmt.Errorf("%w: empty port range", ErrInvalidConfig)
		}
		if !strings.Contains(raw, "-") {
			port, err := strconv.Atoi(raw)
			if err != nil {
				return fmt.Errorf("%w: invalid port %q: %w", ErrInvalidConfig, raw, err)
			}
			if port < 0 || port > 65535 {
				return fmt.Errorf("%w: port %d out of range [0, 65535]", ErrInvalidConfig, port)
			}
			p.Min = port
			p.Max = port
			return nil
		}
		parts := strings.Split(raw, "-")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("%w: invalid port range %q", ErrInvalidConfig, raw)
		}
		minPort, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			return fmt.Errorf("%w: invalid range start %q: %w", ErrInvalidConfig, parts[0], err)
		}
		maxPort, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil {
			return fmt.Errorf("%w: invalid range end %q: %w", ErrInvalidConfig, parts[1], err)
		}
		if minPort < 0 || maxPort > 65535 || minPort > maxPort {
			return fmt.Errorf("%w: port range %d-%d out of bounds or inverted", ErrInvalidConfig, minPort, maxPort)
		}
		p.Min = minPort
		p.Max = maxPort
		return nil
	default:
		return fmt.Errorf("%w: unsupported YAML type %s for port range", ErrInvalidConfig, value.Tag)
	}
}

// Rule defines access permissions and tunnel quotas for a single client Common Name (CN).
type Rule struct {
	CN                string      `yaml:"cn"`
	AllowedSubdomains []string    `yaml:"allowed_subdomains"`
	AllowedTCPPorts   []PortRange `yaml:"allowed_tcp_ports"`
	MaxTunnels        int         `yaml:"max_tunnels"`
}

// Config represents the top-level YAML ACL policy document.
type Config struct {
	Rules []Rule `yaml:"rules"`
}

// Engine evaluates HTTP subdomain and TCP port authorization policies.
type Engine struct {
	allowAll bool
	rules    map[string]Rule
}

// NewAllowAll returns an Engine in open AuthN mode (used when no --acl flag is supplied).
// Any authenticated client with a non-empty CN is allowed to register valid resources.
func NewAllowAll() *Engine {
	return &Engine{
		allowAll: true,
	}
}

// Parse strictly parses a YAML ACL configuration and returns a deny-by-default Engine.
func Parse(data []byte) (*Engine, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		if !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
	} else {
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: unexpected trailing YAML document", ErrInvalidConfig)
		}
	}

	rulesByCN := make(map[string]Rule, len(cfg.Rules))
	for i, r := range cfg.Rules {
		if strings.TrimSpace(r.CN) == "" {
			return nil, fmt.Errorf("%w: rule[%d] has empty cn", ErrInvalidConfig, i)
		}
		if _, exists := rulesByCN[r.CN]; exists {
			return nil, fmt.Errorf("%w: duplicate rule for cn %q", ErrInvalidConfig, r.CN)
		}
		if r.MaxTunnels < 0 {
			return nil, fmt.Errorf("%w: rule for cn %q has negative max_tunnels %d", ErrInvalidConfig, r.CN, r.MaxTunnels)
		}
		normalizedSubs := make([]string, len(r.AllowedSubdomains))
		for j, pat := range r.AllowedSubdomains {
			pat = strings.ToLower(pat)
			if pat == "" {
				return nil, fmt.Errorf("%w: rule for cn %q has empty subdomain pattern", ErrInvalidConfig, r.CN)
			}
			for _, lbl := range strings.Split(pat, ".") {
				if lbl == "" {
					return nil, fmt.Errorf("%w: rule for cn %q has invalid subdomain pattern %q: empty label", ErrInvalidConfig, r.CN, pat)
				}
				if _, err := path.Match(lbl, ""); err != nil {
					return nil, fmt.Errorf("%w: rule for cn %q has invalid subdomain pattern %q: %w", ErrInvalidConfig, r.CN, pat, err)
				}
			}
			normalizedSubs[j] = pat
		}
		r.AllowedSubdomains = normalizedSubs
		for _, pr := range r.AllowedTCPPorts {
			if pr.Min < 0 || pr.Max > 65535 || pr.Min > pr.Max {
				return nil, fmt.Errorf("%w: rule for cn %q has invalid port range %d-%d", ErrInvalidConfig, r.CN, pr.Min, pr.Max)
			}
		}
		rulesByCN[r.CN] = r
	}

	return &Engine{
		allowAll: false,
		rules:    rulesByCN,
	}, nil
}

// LoadFile reads a YAML ACL file from path and parses it via Parse.
func LoadFile(path string) (*Engine, error) {
	cleanPath := filepath.Clean(path)
	data, err := os.ReadFile(cleanPath) // #nosec G304 -- ACL path is explicitly provided by the operator
	if err != nil {
		return nil, fmt.Errorf("%w: read %q: %w", ErrInvalidConfig, cleanPath, err)
	}
	return Parse(data)
}

// AllowHTTP validates whether cn is authorized to expose subdomain given its current activeTunnels count.
func (e *Engine) AllowHTTP(cn, subdomain string, activeTunnels int) error {
	if e == nil {
		return ErrUnauthorized
	}
	if cn == "" || subdomain == "" {
		return ErrUnauthorized
	}
	if e.allowAll {
		return nil
	}

	rule, ok := e.rules[cn]
	if !ok {
		return ErrUnauthorized
	}
	if rule.MaxTunnels > 0 && activeTunnels >= rule.MaxTunnels {
		return ErrMaxTunnelsExceeded
	}
	sub := strings.ToLower(subdomain)
	for _, pattern := range rule.AllowedSubdomains {
		if matchSubdomainPattern(pattern, sub) {
			return nil
		}
	}
	return ErrUnauthorized
}

func matchSubdomainPattern(pattern, subdomain string) bool {
	patLabels := strings.Split(pattern, ".")
	subLabels := strings.Split(subdomain, ".")
	if len(patLabels) != len(subLabels) {
		return false
	}
	for i := range patLabels {
		if patLabels[i] == "" || subLabels[i] == "" {
			return false
		}
		matched, err := path.Match(patLabels[i], subLabels[i])
		if err != nil || !matched {
			return false
		}
	}
	return true
}

// AllowTCP validates whether cn is authorized to expose port given its current activeTunnels count.
func (e *Engine) AllowTCP(cn string, port int, activeTunnels int) error {
	if e == nil {
		return ErrUnauthorized
	}
	if cn == "" || port < 0 || port > 65535 {
		return ErrUnauthorized
	}
	if e.allowAll {
		return nil
	}

	rule, ok := e.rules[cn]
	if !ok {
		return ErrUnauthorized
	}
	if rule.MaxTunnels > 0 && activeTunnels >= rule.MaxTunnels {
		return ErrMaxTunnelsExceeded
	}
	for _, pr := range rule.AllowedTCPPorts {
		if port >= pr.Min && port <= pr.Max {
			return nil
		}
	}
	return ErrUnauthorized
}
