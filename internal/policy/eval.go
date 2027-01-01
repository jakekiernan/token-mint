package policy

import (
	"sort"
	"strings"

	"github.com/jakekiernan/token-mint/internal/config"
)

// Decision is the result of evaluating access policies for a token request.
type Decision struct {
	Allowed bool
	Scopes  []string
	Reason  string
	Code    string
}

// Evaluate applies Okta-style access policies for the client credentials grant.
// requested is the raw scope parameter; empty means "grant the rule default".
func Evaluate(server *config.Server, clientID, grantType, requested string) Decision {
	if grantType != config.GrantClientCreds {
		return Decision{Code: "unsupported_grant_type", Reason: "grant_type must be client_credentials"}
	}

	policies := matchingPolicies(server, clientID)
	if len(policies) == 0 {
		return Decision{Code: "unauthorized_client", Reason: "client is not assigned to an access policy"}
	}

	want, err := parseScopes(requested)
	if err != nil {
		return Decision{Code: "invalid_scope", Reason: err.Error()}
	}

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

func parseScopes(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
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
	return out, nil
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

// JoinScopes formats scopes as a space-delimited claim value.
func JoinScopes(scopes []string) string {
	return strings.Join(scopes, " ")
}

// SplitScopes parses a space-delimited scope claim.
func SplitScopes(scope string) []string {
	if strings.TrimSpace(scope) == "" {
		return nil
	}
	return strings.Fields(scope)
}

// HasAll reports whether granted contains every required scope.
func HasAll(granted, required []string) bool {
	return subset(required, granted)
}
