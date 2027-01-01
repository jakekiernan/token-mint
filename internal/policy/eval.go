package policy

import (
	"sort"
	"strings"

	"github.com/jakekiernan/token-mint/internal/config"
)

type Decision struct {
	Allowed bool
	Scopes  []string
	Roles   []string
	Reason  string
	Code    string
}

// Evaluate applies access policies for client_credentials.
// An empty requested scope grants the first matching rule's scopes.
// A requested scope outside that rule is invalid_scope; it is not dropped.
// A client with assigned roles uses the role path; a config with no roles
// stays on the policy path.
func Evaluate(server *config.Server, clientID, grantType, requested string) Decision {
	if grantType != config.GrantClientCreds {
		return Decision{Code: "unsupported_grant_type", Reason: "grant_type must be client_credentials"}
	}

	if client := server.ClientByID(clientID); client != nil && len(client.Roles) > 0 {
		return evaluateRoles(server, client, requested)
	}

	policies := matchingPolicies(server, clientID)
	if len(policies) == 0 {
		return Decision{Code: "unauthorized_client", Reason: "client is not assigned to an access policy"}
	}

	want := parseScopes(requested)

	catalog := map[string]struct{}{}
	for _, name := range server.ScopeNames() {
		catalog[name] = struct{}{}
	}
	for _, sc := range want {
		if _, ok := catalog[sc]; !ok {
			return Decision{Code: "invalid_scope", Reason: "requested scope is not defined on this authorization server"}
		}
	}

	matchedGrant := false
	for _, p := range policies {
		for _, rule := range p.Rules {
			if !contains(rule.GrantTypes, grantType) {
				continue
			}
			matchedGrant = true
			allowed := unique(rule.Scopes)
			if len(want) == 0 {
				if len(allowed) == 0 {
					continue
				}
				return Decision{Allowed: true, Scopes: allowed}
			}
			if subset(want, allowed) {
				return Decision{Allowed: true, Scopes: want}
			}
		}
	}
	if matchedGrant {
		return Decision{Code: "invalid_scope", Reason: "requested scope is not permitted by access policy"}
	}
	return Decision{Code: "invalid_scope", Reason: "no matching access policy rule"}
}

func evaluateRoles(server *config.Server, client *config.Client, requested string) Decision {
	allowed, err := server.ScopesForRoles(client.Roles)
	if err != nil || len(allowed) == 0 {
		return Decision{Code: "unauthorized_client", Reason: "client roles could not be resolved"}
	}

	want := parseScopes(requested)
	catalog := map[string]struct{}{}
	for _, name := range server.ScopeNames() {
		catalog[name] = struct{}{}
	}
	for _, sc := range want {
		if _, ok := catalog[sc]; !ok {
			return Decision{Code: "invalid_scope", Reason: "requested scope is not defined on this authorization server"}
		}
	}
	roles := unique(client.Roles)
	if len(want) == 0 {
		return Decision{Allowed: true, Scopes: allowed, Roles: roles}
	}
	if subset(want, allowed) {
		return Decision{Allowed: true, Scopes: want, Roles: roles}
	}
	return Decision{Code: "invalid_scope", Reason: "requested scope is not permitted by assigned roles"}
}

func matchingPolicies(server *config.Server, clientID string) []config.Policy {
	var out []config.Policy
	for _, p := range server.PolicySnapshot() {
		if assigned(p.Clients, clientID) {
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Priority < out[j].Priority
	})
	return out
}

func assigned(clients []string, clientID string) bool {
	for _, c := range clients {
		if c == config.AllClients || c == clientID {
			return true
		}
	}
	return false
}

func parseScopes(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Fields(raw)
	seen := map[string]struct{}{}
	var out []string
	for _, p := range parts {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func subset(want, allowed []string) bool {
	set := map[string]struct{}{}
	for _, a := range allowed {
		set[a] = struct{}{}
	}
	for _, w := range want {
		if _, ok := set[w]; !ok {
			return false
		}
	}
	return true
}

func unique(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func JoinScopes(scopes []string) string {
	return strings.Join(scopes, " ")
}
