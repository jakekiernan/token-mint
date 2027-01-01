package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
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

	fmt.Println("demo succeeded")
	return nil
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
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, u, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		return fmt.Errorf("%s %s: got %d want %d (%s)", method, u, resp.StatusCode, want, raw)
	}
	fmt.Println(truncate(raw))
	return nil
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

func init() {
	// Fail fast if loopback is unavailable; demo is offline-only.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		_ = ln.Close()
	}
}
