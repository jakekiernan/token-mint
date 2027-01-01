package policy

import (
	"testing"

	"github.com/jakekiernan/token-mint/internal/config"
)

func testServer() *config.Server {
	return &config.Server{
		ID:       "default",
		Issuer:   "http://127.0.0.1:8080/oauth2/default",
		Audience: "api://orders",
		Scopes: []config.Scope{
			{Name: "orders:read"},
			{Name: "orders:write"},
			{Name: "orders:admin"},
		},
		Policies: []config.Policy{
			{
				Name:     "readers",
				Priority: 1,
				Clients:  []string{"orders-reader"},
				Rules: []config.Rule{{
					Name:       "read",
					GrantTypes: []string{config.GrantClientCreds},
					Scopes:     []string{"orders:read"},
				}},
			},
			{
				Name:     "writers",
				Priority: 1,
				Clients:  []string{"orders-writer"},
				Rules: []config.Rule{{
					Name:       "write",
					GrantTypes: []string{config.GrantClientCreds},
					Scopes:     []string{"orders:read", "orders:write"},
				}},
			},
		},
	}
}

func TestEvaluate(t *testing.T) {
	srv := testServer()
	tests := []struct {
		name      string
		client    string
		grant     string
		requested string
		allowed   bool
		code      string
		scopes    []string
	}{
		{name: "reader default", client: "orders-reader", grant: config.GrantClientCreds, allowed: true, scopes: []string{"orders:read"}},
		{name: "reader explicit", client: "orders-reader", grant: config.GrantClientCreds, requested: "orders:read", allowed: true, scopes: []string{"orders:read"}},
		{name: "reader escalation", client: "orders-reader", grant: config.GrantClientCreds, requested: "orders:write", code: "invalid_scope"},
		{name: "writer subset", client: "orders-writer", grant: config.GrantClientCreds, requested: "orders:read", allowed: true, scopes: []string{"orders:read"}},
		{name: "unknown scope", client: "orders-writer", grant: config.GrantClientCreds, requested: "inventory:read", code: "invalid_scope"},
		{name: "unassigned", client: "orders-unassigned", grant: config.GrantClientCreds, requested: "orders:read", code: "unauthorized_client"},
		{name: "wrong grant", client: "orders-reader", grant: "authorization_code", code: "unsupported_grant_type"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(srv, tt.client, tt.grant, tt.requested)
			if got.Allowed != tt.allowed {
				t.Fatalf("allowed=%v want %v (%+v)", got.Allowed, tt.allowed, got)
			}
			if tt.code != "" && got.Code != tt.code {
				t.Fatalf("code=%s want %s", got.Code, tt.code)
			}
			if tt.allowed && JoinScopes(got.Scopes) != JoinScopes(tt.scopes) {
				t.Fatalf("scopes=%v want %v", got.Scopes, tt.scopes)
			}
			if tt.allowed && len(got.Roles) != 0 {
				t.Fatalf("scope-only decision must omit roles: %v", got.Roles)
			}
		})
	}
}

func roleServer() *config.Server {
	return &config.Server{
		ID:       "default",
		Issuer:   "http://127.0.0.1:8080/oauth2/default",
		Audience: "api://orders",
		Scopes: []config.Scope{
			{Name: "orders:read"},
			{Name: "orders:write"},
			{Name: "reports:read"},
			{Name: "audit:read"},
		},
		Roles: []config.Role{
			{Name: "viewer", Scopes: []string{"orders:read"}},
			{Name: "editor", Scopes: []string{"orders:read", "orders:write"}},
			{Name: "auditor", Scopes: []string{"reports:read", "audit:read"}},
		},
		Clients: []config.Client{
			{ID: "store-viewer", Roles: []string{"viewer"}},
			{ID: "store-editor", Roles: []string{"editor"}},
			{ID: "store-auditor", Roles: []string{"auditor"}},
			{ID: "orders-reader"},
		},
		Policies: []config.Policy{{
			Name:     "readers",
			Priority: 1,
			Clients:  []string{"orders-reader"},
			Rules: []config.Rule{{
				GrantTypes: []string{config.GrantClientCreds},
				Scopes:     []string{"orders:read"},
			}},
		}},
	}
}

func TestEvaluateRoles(t *testing.T) {
	srv := roleServer()
	tests := []struct {
		name      string
		client    string
		requested string
		allowed   bool
		code      string
		scopes    []string
		roles     []string
	}{
		{name: "viewer default", client: "store-viewer", allowed: true, scopes: []string{"orders:read"}, roles: []string{"viewer"}},
		{name: "viewer escalation", client: "store-viewer", requested: "orders:write", code: "invalid_scope"},
		{name: "editor subset", client: "store-editor", requested: "orders:read", allowed: true, scopes: []string{"orders:read"}, roles: []string{"editor"}},
		{name: "auditor reports", client: "store-auditor", requested: "reports:read", allowed: true, scopes: []string{"reports:read"}, roles: []string{"auditor"}},
		{name: "auditor orders", client: "store-auditor", requested: "orders:read", code: "invalid_scope"},
		{name: "scope-only reader", client: "orders-reader", allowed: true, scopes: []string{"orders:read"}},
		{name: "unassigned", client: "missing", requested: "orders:read", code: "unauthorized_client"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(srv, tt.client, config.GrantClientCreds, tt.requested)
			if got.Allowed != tt.allowed {
				t.Fatalf("allowed=%v want %v (%+v)", got.Allowed, tt.allowed, got)
			}
			if tt.code != "" && got.Code != tt.code {
				t.Fatalf("code=%s want %s", got.Code, tt.code)
			}
			if tt.allowed && JoinScopes(got.Scopes) != JoinScopes(tt.scopes) {
				t.Fatalf("scopes=%v want %v", got.Scopes, tt.scopes)
			}
			if tt.allowed && JoinScopes(got.Roles) != JoinScopes(tt.roles) {
				t.Fatalf("roles=%v want %v", got.Roles, tt.roles)
			}
		})
	}
}
