package secret

import "testing"

func TestHashVerify(t *testing.T) {
	hash, err := Hash("orders-reader-secret", FastParams())
	if err != nil {
		t.Fatal(err)
	}
	if !Verify("orders-reader-secret", hash) {
		t.Fatal("match")
	}
	if Verify("wrong-secret", hash) {
		t.Fatal("mismatch")
	}
	if Verify("orders-reader-secret", "not-a-hash") {
		t.Fatal("malformed")
	}
}

func TestHashRejectsEmpty(t *testing.T) {
	if _, err := Hash("", FastParams()); err == nil {
		t.Fatal("empty")
	}
}
