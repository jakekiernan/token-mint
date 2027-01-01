package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	AuthBasic         = "client_secret_basic"
	AuthPost          = "client_secret_post"
	AuthPrivateKeyJWT = "private_key_jwt"
	GrantClientCreds  = "client_credentials"
	AlgES256          = "ES256"
	AlgRS256          = "RS256"
	AllClients        = "ALL_CLIENTS"
	DefaultTTL        = 5 * time.Minute
	MaxTTL            = 15 * time.Minute
	DefaultClockSkew  = 60 * time.Second
)

// Duration unmarshals YAML values such as "5m".
type Duration time.Duration

func (d Duration) Duration() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		var n int64
		if err2 := value.Decode(&n); err2 != nil {
			return fmt.Errorf("duration must be a string such as 5m")
		}
		*d = Duration(time.Duration(n))
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

type Config struct {
	Listen           string   `yaml:"listen"`
	AdminListen      string   `yaml:"admin_listen"`
	DataDir          string   `yaml:"data_dir"`
	PublicURL        string   `yaml:"public_url"`
	FastHash         bool     `yaml:"fast_hash"`
	AllowRemoteAdmin bool     `yaml:"allow_remote_admin"`
	Servers          []Server `yaml:"authorization_servers"`
}

type Server struct {
	mu             sync.RWMutex
	ID             string   `yaml:"id"`
	Issuer         string   `yaml:"issuer"`
	Audience       string   `yaml:"audience"`
	SigningAlg     string   `yaml:"signing_alg"`
	AccessTokenTTL Duration `yaml:"access_token_ttl"`
	DPoPNonce      *bool    `yaml:"dpop_require_nonce,omitempty"`
	Scopes         []Scope  `yaml:"scopes"`
	Roles          []Role   `yaml:"roles,omitempty"`
	Clients        []Client `yaml:"clients"`
	Policies       []Policy `yaml:"policies"`
}

// RequireDPoPNonce defaults to true. Set dpop_require_nonce: false only for tests.
func (s *Server) RequireDPoPNonce() bool {
	if s.DPoPNonce == nil {
		return true
	}
	return *s.DPoPNonce
}

type Role struct {
	Name   string   `yaml:"name"`
	Scopes []string `yaml:"scopes"`
}

type Scope struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
}

type Client struct {
	ID                       string   `yaml:"id"`
	TokenEndpointAuthMethod  string   `yaml:"token_endpoint_auth_method"`
	TokenEndpointAuthMethods []string `yaml:"token_endpoint_auth_methods,omitempty"`
	ClientSecret             string   `yaml:"client_secret,omitempty"`
	ClientSecretHash         string   `yaml:"client_secret_hash,omitempty"`
	PublicKeyPEM             string   `yaml:"public_key_pem,omitempty"`
	JWKSJSON                 string   `yaml:"jwks_json,omitempty"`
	JWKSURI                  string   `yaml:"jwks_uri,omitempty"`
	AssertionAlg             string   `yaml:"assertion_alg,omitempty"`
	DPoPBoundAccessTokens    bool     `yaml:"dpop_bound_access_tokens,omitempty"`
	Roles                    []string `yaml:"roles,omitempty"`
}

// AuthMethods returns the methods this client may use. The list form wins
// when set so a client can allow both a secret method and private_key_jwt.
func (c *Client) AuthMethods() []string {
	if len(c.TokenEndpointAuthMethods) > 0 {
		return append([]string(nil), c.TokenEndpointAuthMethods...)
	}
	if c.TokenEndpointAuthMethod != "" {
		return []string{c.TokenEndpointAuthMethod}
	}
	return []string{AuthBasic}
}

func (c *Client) AllowsAuth(method string) bool {
	for _, m := range c.AuthMethods() {
		if m == method {
			return true
		}
	}
	return false
}

func (c *Client) NeedsSecret() bool {
	return c.AllowsAuth(AuthBasic) || c.AllowsAuth(AuthPost)
}

func (c *Client) NeedsAssertionKey() bool {
	return c.AllowsAuth(AuthPrivateKeyJWT)
}

type Policy struct {
	Name     string   `yaml:"name"`
	Priority int      `yaml:"priority"`
	Clients  []string `yaml:"clients"`
	Rules    []Rule   `yaml:"rules"`
}

type Rule struct {
	Name       string   `yaml:"name"`
	GrantTypes []string `yaml:"grant_types"`
	Scopes     []string `yaml:"scopes"`
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) Validate() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8080"
	}
	if c.AdminListen == "" {
		c.AdminListen = "127.0.0.1:9090"
	}
	if c.DataDir == "" {
		c.DataDir = "./data"
	}
	if c.FastHash && !IsLoopbackListen(c.Listen) {
		return fmt.Errorf("fast_hash is allowed only when listen is loopback")
	}
	if !c.AllowRemoteAdmin && !IsLoopbackListen(c.AdminListen) {
		return fmt.Errorf("admin_listen must be loopback unless allow_remote_admin is true")
	}
	if len(c.Servers) == 0 {
		return fmt.Errorf("at least one authorization server is required")
	}
	seen := map[string]struct{}{}
	issuers := map[string]struct{}{}
	for i := range c.Servers {
		if err := c.Servers[i].validate(); err != nil {
			return fmt.Errorf("authorization server %q: %w", c.Servers[i].ID, err)
		}
		if _, ok := seen[c.Servers[i].ID]; ok {
			return fmt.Errorf("duplicate authorization server id %q", c.Servers[i].ID)
		}
		seen[c.Servers[i].ID] = struct{}{}
		if _, ok := issuers[c.Servers[i].Issuer]; ok {
			return fmt.Errorf("duplicate issuer %q", c.Servers[i].Issuer)
		}
		issuers[c.Servers[i].Issuer] = struct{}{}
	}
	return nil
}

func (s *Server) validate() error {
	if s.ID == "" {
		return fmt.Errorf("id is required")
	}
	if strings.ContainsAny(s.ID, "/\\") {
		return fmt.Errorf("id must not contain path separators")
	}
	if s.Issuer == "" {
		return fmt.Errorf("issuer is required")
	}
	u, err := url.Parse(s.Issuer)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("issuer must be an absolute URL")
	}
	if s.Audience == "" {
		return fmt.Errorf("audience is required")
	}
	if s.SigningAlg == "" {
		s.SigningAlg = AlgES256
	}
	if s.SigningAlg != AlgES256 && s.SigningAlg != AlgRS256 {
		return fmt.Errorf("signing_alg must be ES256 or RS256")
	}
	if s.AccessTokenTTL.Duration() == 0 {
		s.AccessTokenTTL = Duration(DefaultTTL)
	}
	if s.AccessTokenTTL.Duration() < time.Second || s.AccessTokenTTL.Duration() > MaxTTL {
		return fmt.Errorf("access_token_ttl must be between 1s and %s", MaxTTL)
	}
	if len(s.Scopes) == 0 {
		return fmt.Errorf("at least one scope is required")
	}
	scopeSet := map[string]struct{}{}
	for _, sc := range s.Scopes {
		if sc.Name == "" || strings.ContainsAny(sc.Name, " \t") {
			return fmt.Errorf("invalid scope name %q", sc.Name)
		}
		if _, ok := scopeSet[sc.Name]; ok {
			return fmt.Errorf("duplicate scope %q", sc.Name)
		}
		scopeSet[sc.Name] = struct{}{}
	}
	roleSet := map[string]struct{}{}
	for _, role := range s.Roles {
		if role.Name == "" || strings.ContainsAny(role.Name, " \t") {
			return fmt.Errorf("invalid role name %q", role.Name)
		}
		if _, ok := roleSet[role.Name]; ok {
			return fmt.Errorf("duplicate role %q", role.Name)
		}
		if len(role.Scopes) == 0 {
			return fmt.Errorf("role %q must list scopes", role.Name)
		}
		seenScope := map[string]struct{}{}
		for _, sc := range role.Scopes {
			if _, ok := scopeSet[sc]; !ok {
				return fmt.Errorf("role %q references unknown scope %q", role.Name, sc)
			}
			if _, ok := seenScope[sc]; ok {
				return fmt.Errorf("role %q repeats scope %q", role.Name, sc)
			}
			seenScope[sc] = struct{}{}
		}
		roleSet[role.Name] = struct{}{}
	}
	if len(s.Clients) == 0 {
		return fmt.Errorf("at least one client is required")
	}
	clientIDs := map[string]struct{}{}
	for i := range s.Clients {
		if err := s.Clients[i].validate(); err != nil {
			return fmt.Errorf("client %q: %w", s.Clients[i].ID, err)
		}
		if _, ok := clientIDs[s.Clients[i].ID]; ok {
			return fmt.Errorf("duplicate client %q", s.Clients[i].ID)
		}
		seenRole := map[string]struct{}{}
		for _, name := range s.Clients[i].Roles {
			if _, ok := roleSet[name]; !ok {
				return fmt.Errorf("client %q references unknown role %q", s.Clients[i].ID, name)
			}
			if _, ok := seenRole[name]; ok {
				return fmt.Errorf("client %q repeats role %q", s.Clients[i].ID, name)
			}
			seenRole[name] = struct{}{}
		}
		clientIDs[s.Clients[i].ID] = struct{}{}
	}
	if len(s.Policies) == 0 && len(s.Roles) == 0 {
		return fmt.Errorf("at least one policy or role is required")
	}
	for _, p := range s.Policies {
		if p.Name == "" {
			return fmt.Errorf("policy name is required")
		}
		if len(p.Clients) == 0 {
			return fmt.Errorf("policy %q must assign clients", p.Name)
		}
		for _, cid := range p.Clients {
			if cid == AllClients {
				continue
			}
			if _, ok := clientIDs[cid]; !ok {
				return fmt.Errorf("policy %q references unknown client %q", p.Name, cid)
			}
		}
		if len(p.Rules) == 0 {
			return fmt.Errorf("policy %q must contain rules", p.Name)
		}
		for _, r := range p.Rules {
			if len(r.GrantTypes) == 0 {
				return fmt.Errorf("policy %q rule %q needs grant_types", p.Name, r.Name)
			}
			for _, sc := range r.Scopes {
				if _, ok := scopeSet[sc]; !ok {
					return fmt.Errorf("policy %q rule %q references unknown scope %q", p.Name, r.Name, sc)
				}
			}
		}
	}
	return nil
}

func (c *Client) validate() error {
	if c.ID == "" {
		return fmt.Errorf("id is required")
	}
	if len(c.TokenEndpointAuthMethods) == 0 && c.TokenEndpointAuthMethod == "" {
		c.TokenEndpointAuthMethod = AuthBasic
	}
	methods, err := normalizeAuthMethods(c.TokenEndpointAuthMethod, c.TokenEndpointAuthMethods)
	if err != nil {
		return err
	}
	c.TokenEndpointAuthMethods = methods
	if c.TokenEndpointAuthMethod == "" {
		c.TokenEndpointAuthMethod = methods[0]
	}
	if !contains(methods, c.TokenEndpointAuthMethod) {
		return fmt.Errorf("token_endpoint_auth_method %q is not in token_endpoint_auth_methods", c.TokenEndpointAuthMethod)
	}
	if c.NeedsSecret() && c.ClientSecret == "" && c.ClientSecretHash == "" {
		return fmt.Errorf("client_secret or client_secret_hash is required")
	}
	if c.NeedsAssertionKey() {
		if c.PublicKeyPEM == "" && c.JWKSJSON == "" && c.JWKSURI == "" {
			return fmt.Errorf("public_key_pem, jwks_json, or jwks_uri is required")
		}
		if c.AssertionAlg == "" {
			c.AssertionAlg = AlgES256
		}
		if c.AssertionAlg != AlgES256 && c.AssertionAlg != AlgRS256 {
			return fmt.Errorf("assertion_alg must be ES256 or RS256")
		}
		if c.JWKSURI != "" {
			if err := checkClientJWKSURI(c.JWKSURI); err != nil {
				return err
			}
		}
		if c.JWKSJSON != "" {
			if err := validateJWKSJSON(c.JWKSJSON); err != nil {
				return err
			}
		}
	}
	return nil
}

func normalizeAuthMethods(single string, list []string) ([]string, error) {
	src := list
	if len(src) == 0 {
		src = []string{single}
	}
	seen := map[string]struct{}{}
	var out []string
	for _, m := range src {
		switch m {
		case AuthBasic, AuthPost, AuthPrivateKeyJWT:
		default:
			return nil, fmt.Errorf("unsupported token_endpoint_auth_method %q", m)
		}
		if _, ok := seen[m]; ok {
			return nil, fmt.Errorf("duplicate token_endpoint_auth_method %q", m)
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one token endpoint auth method is required")
	}
	return out, nil
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func checkClientJWKSURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("jwks_uri must be an absolute URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("jwks_uri must be https, or http on loopback")
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateJWKSJSON(raw string) error {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return fmt.Errorf("jwks_json: %w", err)
	}
	if len(doc.Keys) == 0 {
		return fmt.Errorf("jwks_json must contain keys")
	}
	return nil
}

func (s *Server) ScopeNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.Scopes))
	for _, sc := range s.Scopes {
		out = append(out, sc.Name)
	}
	return out
}

// ClientByID returns a copy. Admin registration can reallocate the client slice.
func (s *Server) ClientByID(id string) *Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.Clients {
		if s.Clients[i].ID == id {
			c := s.Clients[i]
			c.Roles = append([]string(nil), s.Clients[i].Roles...)
			c.TokenEndpointAuthMethods = append([]string(nil), s.Clients[i].TokenEndpointAuthMethods...)
			return &c
		}
	}
	return nil
}

func (s *Server) ClientSnapshot() []Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Client, len(s.Clients))
	copy(out, s.Clients)
	for i := range out {
		out[i].Roles = append([]string(nil), s.Clients[i].Roles...)
		out[i].TokenEndpointAuthMethods = append([]string(nil), s.Clients[i].TokenEndpointAuthMethods...)
	}
	return out
}

func (s *Server) RoleSnapshot() []Role {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Role, len(s.Roles))
	for i, role := range s.Roles {
		out[i] = role
		out[i].Scopes = append([]string(nil), role.Scopes...)
	}
	return out
}

func (s *Server) ScopesForRoles(names []string) ([]string, error) {
	byName := map[string][]string{}
	for _, role := range s.RoleSnapshot() {
		byName[role.Name] = role.Scopes
	}
	seen := map[string]struct{}{}
	var out []string
	for _, name := range names {
		scopes, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("unknown role %q", name)
		}
		for _, sc := range scopes {
			if _, dup := seen[sc]; dup {
				continue
			}
			seen[sc] = struct{}{}
			out = append(out, sc)
		}
	}
	return out, nil
}

func (s *Server) PolicySnapshot() []Policy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Policy, len(s.Policies))
	for i, p := range s.Policies {
		out[i] = p
		out[i].Clients = append([]string(nil), p.Clients...)
		out[i].Rules = append([]Rule(nil), p.Rules...)
		for j := range out[i].Rules {
			out[i].Rules[j].GrantTypes = append([]string(nil), p.Rules[j].GrantTypes...)
			out[i].Rules[j].Scopes = append([]string(nil), p.Rules[j].Scopes...)
		}
	}
	return out
}

func (s *Server) AddClient(c Client, policyName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.Clients {
		if s.Clients[i].ID == c.ID {
			return fmt.Errorf("client exists")
		}
	}
	found := false
	for i := range s.Policies {
		if s.Policies[i].Name == policyName {
			s.Policies[i].Clients = append(s.Policies[i].Clients, c.ID)
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("unknown policy")
	}
	s.Clients = append(s.Clients, c)
	return nil
}

func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
