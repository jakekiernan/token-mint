package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/jakekiernan/token-mint/internal/config"
	"github.com/jakekiernan/token-mint/internal/oauth"
	"github.com/jakekiernan/token-mint/internal/secret"
)

// API serves the loopback admin listener. Responses never include secret hashes or private keys.
type API struct {
	mu         sync.Mutex
	tokenHash  [32]byte
	servers    map[string]*oauth.AS
	hashParams secret.Params
	dataDir    string
}

func New(token string, servers map[string]*oauth.AS, hashParams secret.Params, dataDir string) *API {
	return &API{
		tokenHash:  sha256.Sum256([]byte(token)),
		servers:    servers,
		hashParams: hashParams,
		dataDir:    dataDir,
	}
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
		h := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(h, prefix) {
			unauthorized(w)
			return
		}
		got := sha256.Sum256([]byte(strings.TrimPrefix(h, prefix)))
		if subtle.ConstantTimeCompare(got[:], a.tokenHash[:]) != 1 {
			unauthorized(w)
			return
		}
		next(w, r)
	}
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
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
	for _, c := range as.Server().ClientSnapshot() {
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
		Policy string `json:"policy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	if req.ID == "" || req.Policy == "" {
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
	client := config.Client{
		ID:                      req.ID,
		TokenEndpointAuthMethod: req.Method,
		ClientSecretHash:        hash,
	}
	if err := as.Server().AddClient(client, req.Policy); err != nil {
		status := http.StatusBadRequest
		if err.Error() == "client exists" {
			status = http.StatusConflict
		}
		http.Error(w, `{"error":"`+err.Error()+`"}`, status)
		return
	}
	if err := persistRuntimeClients(a.dataDir, as.Server()); err != nil {
		http.Error(w, `{"error":"persist_failed"}`, http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":                         req.ID,
		"token_endpoint_auth_method": req.Method,
		"policy":                     req.Policy,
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

type runtimeState struct {
	Clients  []config.Client `json:"clients"`
	Policies []config.Policy `json:"policies"`
}

func persistRuntimeClients(dataDir string, server *config.Server) error {
	if dataDir == "" {
		return nil
	}
	dir := filepath.Join(dataDir, "servers", server.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	st := runtimeState{Clients: server.ClientSnapshot(), Policies: server.PolicySnapshot()}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "runtime.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadRuntime replaces clients and policies from data_dir after the first admin write.
// YAML remains the source of truth until that file exists.
func LoadRuntime(dataDir string, server *config.Server) error {
	path := filepath.Join(dataDir, "servers", server.ID, "runtime.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var st runtimeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	if len(st.Clients) > 0 {
		server.Clients = st.Clients
	}
	if len(st.Policies) > 0 {
		server.Policies = st.Policies
	}
	return nil
}
