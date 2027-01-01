package oauth_test

import (
	"net/http"
	"strings"
	"testing"
)

func TestUnsupportedGrantAndMissingAuth(t *testing.T) {
	e := setup(t)
	req, _ := http.NewRequest(http.MethodPost, e.mint.URL+"/oauth2/default/v1/token", strings.NewReader("grant_type=client_credentials&scope=orders:read"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth status=%d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, e.mint.URL+"/oauth2/default/v1/token", strings.NewReader("grant_type=password&scope=orders:read"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("orders-reader", "orders-reader-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsupported grant status=%d", resp.StatusCode)
	}
}
