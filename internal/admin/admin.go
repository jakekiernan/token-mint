package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/oauth"
	"github.com/jakekiernan/token-mint/internal/secret"
)

// API is a localhost administration surface.
type API struct {
	mu         sync.Mutex
	token      string
	servers    map[string]*oauth.AS
	hashParams secret.Params
}

func New(token string, servers map[string]*oauth.AS, hashParams secret.Params) *API {
	return &API{token: token, servers: servers, hashParams: hashParams}
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/v1/servers", a.auth(a.listServers))
	mux.HandleFunc("GET /admin/v1/servers/{id}", a.auth(a.getServer))
	mux.HandleFunc("POST /admin/v1/servers/{id}/keys/rotate", a.auth(a.rotate))
	mux.HandleFunc("GET /admin/v1/servers/{id}/clients", a.auth(a.listClients))
	mux.HandleFunc("POST /admin/v1/servers/{id}/clients", a.auth(a.createClient))
	return mux
}

func (a *API) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(a.token)) != 1 {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (a *API) listServers(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	type item struct {
		ID       string `json:"id"`
		Issuer   string `json:"issuer"`
		Audience string `json:"audience"`
		Alg      string `json:"signing_alg"`
	}
	var out []item
	for _, as := range a.servers {
		s := as.Server()
		out = append(out, item{ID: s.ID, Issuer: s.Issuer, Audience: s.Audience, Alg: s.SigningAlg})
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": out})
}

func (a *API) getServer(w http.ResponseWriter, r *http.Request) {
	as := a.lookup(r.PathValue("id"))
	if as == nil {
		http.NotFound(w, r)
		return
	}
	s := as.Server()
	writeJSON(w, http.StatusOK, map[string]any{
		"id":               s.ID,
		"issuer":           s.Issuer,
		"audience":         s.Audience,
		"signing_alg":      s.SigningAlg,
		"access_token_ttl": s.AccessTokenTTL.Duration().String(),
		"scopes":           s.ScopeNames(),
		"active_kid":       as.Keys().Active().KID,
	})
}

func (a *API) rotate(w http.ResponseWriter, r *http.Request) {
	as := a.lookup(r.PathValue("id"))
	if as == nil {
		http.NotFound(w, r)
		return
	}
	key, err := as.Keys().Rotate()
	if err != nil {
		http.Error(w, `{"error":"rotation_failed"}`, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kid": key.KID, "alg": key.Alg})
}

func (a *API) listClients(w http.ResponseWriter, r *http.Request) {
	as := a.lookup(r.PathValue("id"))
	if as == nil {
		http.NotFound(w, r)
		return
	}
	type item struct {
		ID     string `json:"id"`
		Method string `json:"token_endpoint_auth_method"`
	}
	var out []item
	for _, c := range as.Server().Clients {
		out = append(out, item{ID: c.ID, Method: c.TokenEndpointAuthMethod})
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": out})
}

func (a *API) createClient(w http.ResponseWriter, r *http.Request) {
	as := a.lookup(r.PathValue("id"))
	if as == nil {
		http.NotFound(w, r)
		return
	}
	var req struct {
		ID     string `json:"id"`
		Method string `json:"token_endpoint_auth_method"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if req.ID == "" {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if req.Method == "" {
		req.Method = config.AuthBasic
	}
	if req.Method != config.AuthBasic && req.Method != config.AuthPost {
		http.Error(w, `{"error":"unsupported_auth_method"}`, http.StatusBadRequest)
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if as.Server().ClientByID(req.ID) != nil {
		http.Error(w, `{"error":"client_exists"}`, http.StatusConflict)
		return
	}
	plain, err := randomSecret()
	if err != nil {
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	hash, err := secret.Hash(plain, a.hashParams)
	if err != nil {
		http.Error(w, `{"error":"server_error"}`, http.StatusInternalServerError)
		return
	}
	as.Server().Clients = append(as.Server().Clients, config.Client{
		ID:                      req.ID,
		TokenEndpointAuthMethod: req.Method,
		ClientSecretHash:        hash,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":                         req.ID,
		"token_endpoint_auth_method": req.Method,
		"client_secret":              plain,
	})
}

func (a *API) lookup(id string) *oauth.AS {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.servers[id]
}

func randomSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
