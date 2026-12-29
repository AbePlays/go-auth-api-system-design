package auth

import (
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashAndVerifyPassword(t *testing.T) {
	const password = "correct horse battery staple"

	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() error = %v", err)
	}

	if hash == password {
		t.Fatal("hash must not equal the plaintext password")
	}

	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		t.Fatalf("bcrypt.Cost() error = %v", err)
	}
	if cost != 12 {
		t.Fatalf("cost = %d, want 12", cost)
	}

	if !VerifyPassword(hash, password) {
		t.Fatal("VerifyPassword() = false for the correct password")
	}

	if VerifyPassword(hash, "wrong password") {
		t.Fatal("VerifyPassword() = true for the wrong password")
	}

	secondHash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword() second call error = %v", err)
	}
	if secondHash == hash {
		t.Fatal("two hashes of the same password must differ (unique salt)")
	}
}

func TestHashPasswordTooLong(t *testing.T) {
	if _, err := HashPassword(strings.Repeat("a", 73)); err == nil {
		t.Fatal("HashPassword() error = nil for a password longer than 72 bytes, want error")
	}
}

func TestVerifyPasswordMalformedHash(t *testing.T) {
	if VerifyPassword("not-a-bcrypt-hash", "anything") {
		t.Fatal("VerifyPassword() = true for a malformed hash, want false")
	}
}
