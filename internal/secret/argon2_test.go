package secret

import "testing"

func TestHashVerify(t *testing.T) {
	hash, err := Hash("orders-reader-secret", FastParams())
	if err != nil {
		t.Fatal(err)
	}
	if !Verify("orders-reader-secret", hash) {
		t.Fatal("expected matching secret to verify")
	}
	if Verify("wrong-secret", hash) {
		t.Fatal("expected wrong secret to fail")
	}
	if Verify("orders-reader-secret", "not-a-hash") {
		t.Fatal("malformed hash must fail closed")
	}
}

func TestHashRejectsEmpty(t *testing.T) {
	if _, err := Hash("", FastParams()); err == nil {
		t.Fatal("expected error")
	}
}
