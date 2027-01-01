package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jakekiernan/token-mint/pkg/dpop"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "demo failed: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "token-mint-demo-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	mintBin := filepath.Join(tmp, "mint")
	resBin := filepath.Join(tmp, "resource")
	if err := build(root, mintBin, "./cmd/mint"); err != nil {
		return err
	}
	if err := build(root, resBin, "./cmd/resource"); err != nil {
		return err
	}

	cfgSrc := filepath.Join(root, "configs", "demo.yaml")
	cfgDst := filepath.Join(tmp, "demo.yaml")
	raw, err := os.ReadFile(cfgSrc)
	if err != nil {
		return err
	}
	raw = bytes.ReplaceAll(raw, []byte("data_dir: \"./data\""), []byte("data_dir: \""+filepath.Join(tmp, "data")+"\""))
	if err := os.WriteFile(cfgDst, raw, 0o600); err != nil {
		return err
	}

	mint := exec.Command(mintBin, "-config", cfgDst)
	mint.Stdout = os.Stdout
	mint.Stderr = os.Stderr
	mint.Env = append(os.Environ(), "TOKEN_MINT_ADMIN_TOKEN=demo-admin-token")
	if err := mint.Start(); err != nil {
		return err
	}
	defer kill(mint)

	res := exec.Command(resBin)
	res.Stdout = os.Stdout
	res.Stderr = os.Stderr
	if err := res.Start(); err != nil {
		return err
	}
	defer kill(res)

	if err := waitHTTP("http://127.0.0.1:8080/healthz"); err != nil {
		return err
	}
	if err := waitHTTP("http://127.0.0.1:8081/healthz"); err != nil {
		return err
	}

	fmt.Println("== metadata ==")
	if err := getOK("http://127.0.0.1:8080/oauth2/default/.well-known/oauth-authorization-server"); err != nil {
		return err
	}
	if err := getOK("http://127.0.0.1:8081/.well-known/oauth-protected-resource"); err != nil {
		return err
	}

	fmt.Println("== reader token (client_secret_basic) ==")
	readerTok, err := tokenBasic("orders-reader", "orders-reader-secret", "orders:read")
	if err != nil {
		return err
	}

	fmt.Println("== reader can GET /v1/orders ==")
	if err := api("GET", "http://127.0.0.1:8081/v1/orders", readerTok, nil, http.StatusOK); err != nil {
		return err
	}

	fmt.Println("== reader cannot POST /v1/orders (scope escalation denied) ==")
	if err := api("POST", "http://127.0.0.1:8081/v1/orders", readerTok, []byte(`{"item":"gadget"}`), http.StatusForbidden); err != nil {
		return err
	}

	fmt.Println("== reader cannot request orders:write ==")
	if err := tokenBasicExpect("orders-reader", "orders-reader-secret", "orders:write", http.StatusBadRequest); err != nil {
		return err
	}

	fmt.Println("== writer token (client_secret_post) can create ==")
	writerTok, err := tokenPost("orders-writer", "orders-writer-secret", "orders:read orders:write")
	if err != nil {
		return err
	}
	if err := api("POST", "http://127.0.0.1:8081/v1/orders", writerTok, []byte(`{"item":"gadget"}`), http.StatusCreated); err != nil {
		return err
	}

	fmt.Println("== private_key_jwt admin token ==")
	svcTok, err := tokenPrivateKeyJWT()
	if err != nil {
		return err
	}
	if err := api("GET", "http://127.0.0.1:8081/v1/admin/stats", svcTok, nil, http.StatusOK); err != nil {
		return err
	}

	fmt.Println("== introspection ==")
	if err := introspect(readerTok, true); err != nil {
		return err
	}

	fmt.Println("== revocation ==")
	if err := revoke(readerTok); err != nil {
		return err
	}
	if err := introspect(readerTok, false); err != nil {
		return err
	}

	fmt.Println("== inventory token is rejected by orders API (wrong audience) ==")
	invTok, err := tokenBasicURL("http://127.0.0.1:8080/oauth2/inventory/v1/token", "inventory-reader", "inventory-reader-secret", "inventory:read")
	if err != nil {
		return err
	}
	if err := api("GET", "http://127.0.0.1:8081/v1/orders", invTok, nil, http.StatusUnauthorized); err != nil {
		return err
	}

	fmt.Println("== unassigned client is denied ==")
	if err := tokenBasicExpect("orders-unassigned", "orders-unassigned-secret", "orders:read", http.StatusUnauthorized); err != nil {
		return err
	}

	fmt.Println("== scope-only reader cannot call store routes ==")
	readerTok2, err := tokenBasic("orders-reader", "orders-reader-secret", "orders:read")
	if err != nil {
		return err
	}
	if err := api("GET", "http://127.0.0.1:8081/v1/inventory", readerTok2, nil, http.StatusForbidden); err != nil {
		return err
	}

	if err := roleMatrix(); err != nil {
		return err
	}

	if err := dpopDemo(); err != nil {
		return err
	}

	fmt.Println("demo succeeded")
	return nil
}

func roleMatrix() error {
	roles := []struct {
		id     string
		secret string
		role   string
	}{
		{"store-viewer", "store-viewer-secret", "viewer"},
		{"store-editor", "store-editor-secret", "editor"},
		{"store-admin", "store-admin-secret", "admin"},
		{"store-auditor", "store-auditor-secret", "auditor"},
		{"billing-service", "billing-service-secret", "billing-service"},
		{"inventory-sync", "inventory-sync-secret", "inventory-sync"},
	}
	calls := []struct {
		method string
		path   string
		body   []byte
		want   map[string]int
	}{
		{"GET", "/v1/orders", nil, map[string]int{"viewer": 200, "editor": 200, "admin": 200, "auditor": 403, "billing-service": 200, "inventory-sync": 403}},
		{"POST", "/v1/orders", []byte(`{"item":"gadget"}`), map[string]int{"viewer": 403, "editor": 201, "admin": 201, "auditor": 403, "billing-service": 403, "inventory-sync": 403}},
		{"GET", "/v1/inventory", nil, map[string]int{"viewer": 200, "editor": 200, "admin": 200, "auditor": 403, "billing-service": 403, "inventory-sync": 200}},
		{"POST", "/v1/inventory", []byte(`{"sku":"widget","qty":9}`), map[string]int{"viewer": 403, "editor": 200, "admin": 200, "auditor": 403, "billing-service": 403, "inventory-sync": 200}},
		{"GET", "/v1/refunds", nil, map[string]int{"viewer": 200, "editor": 200, "admin": 200, "auditor": 403, "billing-service": 200, "inventory-sync": 403}},
		{"POST", "/v1/refunds", []byte(`{"order_id":"ord_1001","amount_cents":2500}`), map[string]int{"viewer": 403, "editor": 201, "admin": 201, "auditor": 403, "billing-service": 201, "inventory-sync": 403}},
		{"POST", "/v1/refunds", []byte(`{"order_id":"ord_1001","amount_cents":25000}`), map[string]int{"viewer": 403, "editor": 403, "admin": 201, "auditor": 403, "billing-service": 403, "inventory-sync": 403}},
		{"GET", "/v1/reports", nil, map[string]int{"viewer": 403, "editor": 403, "admin": 200, "auditor": 200, "billing-service": 403, "inventory-sync": 403}},
		{"GET", "/v1/audit", nil, map[string]int{"viewer": 403, "editor": 403, "admin": 200, "auditor": 200, "billing-service": 403, "inventory-sync": 403}},
		{"GET", "/v1/admin/users", nil, map[string]int{"viewer": 403, "editor": 403, "admin": 200, "auditor": 403, "billing-service": 403, "inventory-sync": 403}},
		{"POST", "/v1/admin/users", []byte(`{"name":"demo-clerk"}`), map[string]int{"viewer": 403, "editor": 403, "admin": 201, "auditor": 403, "billing-service": 403, "inventory-sync": 403}},
	}

	fmt.Println("== role matrix ==")
	tokens := map[string]string{}
	for _, r := range roles {
		tok, err := tokenBasicOmitScope(r.id, r.secret)
		if err != nil {
			return err
		}
		tokens[r.role] = tok
	}
	for _, call := range calls {
		for _, r := range roles {
			want := call.want[r.role]
			got, err := apiStatus(call.method, "http://127.0.0.1:8081"+call.path, tokens[r.role], call.body)
			if err != nil {
				return err
			}
			result := "DENY"
			if got >= 200 && got < 300 {
				result = "ALLOW"
			}
			fmt.Printf("%s %s %s -> %d %s\n", r.role, call.method, call.path, got, result)
			if got != want {
				return fmt.Errorf("%s %s %s: got %d want %d", r.role, call.method, call.path, got, want)
			}
		}
	}
	fmt.Println("== missing token is 401 ==")
	got, err := apiStatus("GET", "http://127.0.0.1:8081/v1/orders", "", nil)
	if err != nil {
		return err
	}
	fmt.Printf("anonymous GET /v1/orders -> %d\n", got)
	if got != http.StatusUnauthorized {
		return fmt.Errorf("anonymous GET /v1/orders: got %d want 401", got)
	}
	return nil
}

func dpopDemo() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tokenURL := "http://127.0.0.1:8080/oauth2/default/v1/token"
	ordersURL := "http://127.0.0.1:8081/v1/orders"

	fmt.Println("== dpop nonce challenge at token endpoint ==")
	proof, err := dpop.Sign(key, "POST", tokenURL, "", "", "", time.Now())
	if err != nil {
		return err
	}
	status, body, nonce, err := postDPoPToken(proof)
	if err != nil {
		return err
	}
	fmt.Printf("token nonce challenge -> %d\n", status)
	if status != http.StatusBadRequest || nonce == "" || !strings.Contains(string(body), "use_dpop_nonce") {
		return fmt.Errorf("expected token nonce challenge, got %d %s", status, body)
	}

	fmt.Println("== dpop-bound token ==")
	proof, err = dpop.Sign(key, "POST", tokenURL, "", nonce, "", time.Now())
	if err != nil {
		return err
	}
	status, body, _, err = postDPoPToken(proof)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("dpop token: %d %s", status, body)
	}
	var doc struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return err
	}
	if doc.TokenType != "DPoP" || doc.AccessToken == "" {
		return fmt.Errorf("expected DPoP token, got %s", body)
	}
	fmt.Printf("token_type=%s token=%s...\n", doc.TokenType, doc.AccessToken[:24])

	fmt.Println("== dpop nonce challenge at store API ==")
	proof, err = dpop.Sign(key, "GET", ordersURL, "", "", dpop.AccessTokenHash(doc.AccessToken), time.Now())
	if err != nil {
		return err
	}
	status, raw, nonce, www, err := doDPoPAPI("GET", ordersURL, doc.AccessToken, proof)
	if err != nil {
		return err
	}
	fmt.Printf("store nonce challenge -> %d\n", status)
	if status != http.StatusUnauthorized || nonce == "" || !strings.Contains(www, "use_dpop_nonce") {
		return fmt.Errorf("expected store nonce challenge, got %d %s %s", status, www, raw)
	}

	fmt.Println("== dpop-bound token accepted ==")
	proof, err = dpop.Sign(key, "GET", ordersURL, "", nonce, dpop.AccessTokenHash(doc.AccessToken), time.Now())
	if err != nil {
		return err
	}
	status, raw, _, _, err = doDPoPAPI("GET", ordersURL, doc.AccessToken, proof)
	if err != nil {
		return err
	}
	fmt.Printf("dpop GET /v1/orders -> %d\n", status)
	if status != http.StatusOK {
		return fmt.Errorf("dpop GET /v1/orders: %d %s", status, raw)
	}

	fmt.Println("== replayed dpop proof rejected ==")
	status, raw, _, _, err = doDPoPAPI("GET", ordersURL, doc.AccessToken, proof)
	if err != nil {
		return err
	}
	fmt.Printf("replayed proof -> %d\n", status)
	if status != http.StatusUnauthorized {
		return fmt.Errorf("replayed proof: got %d want 401 (%s)", status, raw)
	}

	fmt.Println("== mismatched dpop proof rejected ==")
	bad, err := dpop.Sign(other, "GET", ordersURL, "", nonce, dpop.AccessTokenHash(doc.AccessToken), time.Now())
	if err != nil {
		return err
	}
	status, raw, _, _, err = doDPoPAPI("GET", ordersURL, doc.AccessToken, bad)
	if err != nil {
		return err
	}
	fmt.Printf("mismatched proof -> %d\n", status)
	if status != http.StatusUnauthorized {
		return fmt.Errorf("mismatched proof: got %d want 401 (%s)", status, raw)
	}

	fmt.Println("== bearer presentation of dpop token rejected ==")
	if err := api("GET", ordersURL, doc.AccessToken, nil, http.StatusUnauthorized); err != nil {
		return err
	}
	return nil
}

func postDPoPToken(proof string) (int, []byte, string, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"orders:read"}}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8080/oauth2/default/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	req.SetBasicAuth("orders-dpop", "orders-dpop-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, resp.Header.Get("DPoP-Nonce"), nil
}

func doDPoPAPI(method, u, token, proof string) (int, []byte, string, string, error) {
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		return 0, nil, "", "", err
	}
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", proof)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, "", "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, resp.Header.Get("DPoP-Nonce"), resp.Header.Get("WWW-Authenticate"), nil
}

func build(root, out, pkg string) error {
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = root
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func kill(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
}

func waitHTTP(url string) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", url)
}

func getOK(u string) error {
	resp, err := http.Get(u)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %d %s", u, resp.StatusCode, body)
	}
	fmt.Println(truncate(body))
	return nil
}

func tokenBasic(id, secret, scope string) (string, error) {
	return tokenBasicURL("http://127.0.0.1:8080/oauth2/default/v1/token", id, secret, scope)
}

func tokenBasicOmitScope(id, secret string) (string, error) {
	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8080/oauth2/default/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	return readToken(req, http.StatusOK)
}

func tokenBasicURL(endpoint, id, secret, scope string) (string, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	return readToken(req, http.StatusOK)
}

func tokenBasicExpect(id, secret, scope string, status int) error {
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8080/oauth2/default/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	_, err = readToken(req, status)
	return err
}

func tokenPost(id, secret, scope string) (string, error) {
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"scope":         {scope},
		"client_id":     {id},
		"client_secret": {secret},
	}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8080/oauth2/default/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return readToken(req, http.StatusOK)
}

func tokenPrivateKeyJWT() (string, error) {
	key, err := loadECPrivate("testdata/orders-svc-private.pem")
	if err != nil {
		return "", err
	}
	now := time.Now()
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	claims := jwt.RegisteredClaims{
		Issuer:    "orders-svc",
		Subject:   "orders-svc",
		Audience:  jwt.ClaimStrings{"http://127.0.0.1:8080/oauth2/default/v1/token"},
		ExpiresAt: jwt.NewNumericDate(now.Add(2 * time.Minute)),
		IssuedAt:  jwt.NewNumericDate(now),
		ID:        fmt.Sprintf("%x", jti),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	assertion, err := tok.SignedString(key)
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"scope":                 {"orders:admin"},
		"client_id":             {"orders-svc"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8080/oauth2/default/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return readToken(req, http.StatusOK)
}

func introspect(token string, wantActive bool) error {
	form := url.Values{"token": {token}}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8080/oauth2/default/v1/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-reader", "orders-reader-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("introspect: %d %s", resp.StatusCode, body)
	}
	var doc struct {
		Active bool `json:"active"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return err
	}
	if doc.Active != wantActive {
		return fmt.Errorf("introspect active=%v want %v (%s)", doc.Active, wantActive, body)
	}
	fmt.Println(truncate(body))
	return nil
}

func revoke(token string) error {
	form := url.Values{"token": {token}}
	req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:8080/oauth2/default/v1/revoke", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-reader", "orders-reader-secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("revoke: %d %s", resp.StatusCode, body)
	}
	return nil
}

func api(method, u, token string, body []byte, want int) error {
	got, raw, err := doAPI(method, u, token, body)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%s %s: got %d want %d (%s)", method, u, got, want, raw)
	}
	fmt.Println(truncate(raw))
	return nil
}

func apiStatus(method, u, token string, body []byte) (int, error) {
	got, _, err := doAPI(method, u, token, body)
	return got, err
}

func doAPI(method, u, token string, body []byte) (int, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, u, rdr)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, nil
}

func readToken(req *http.Request, want int) (string, error) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		return "", fmt.Errorf("token: got %d want %d (%s)", resp.StatusCode, want, raw)
	}
	if want != http.StatusOK {
		fmt.Println(truncate(raw))
		return "", nil
	}
	var doc struct {
		AccessToken string `json:"access_token"`
		Scope       string `json:"scope"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", err
	}
	if doc.AccessToken == "" {
		return "", fmt.Errorf("missing access_token: %s", raw)
	}
	fmt.Printf("scope=%s token=%s...\n", doc.Scope, doc.AccessToken[:24])
	return doc.AccessToken, nil
}

func loadECPrivate(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("invalid pem")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("not ecdsa")
	}
	return key, nil
}

func truncate(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 240 {
		return s[:240] + "..."
	}
	return s
}
