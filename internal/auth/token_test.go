package auth

import "testing"

func TestNewSessionToken(t *testing.T) {
	raw1, hash1, err := NewSessionToken()
	if err != nil {
		t.Fatalf("NewSessionToken failed: %v", err)
	}
	if raw1 == "" || hash1 == "" {
		t.Fatal("expected non-empty raw and hash")
	}
	if raw1 == hash1 {
		t.Fatal("expected hash to differ from raw token")
	}
	if got := HashSessionToken(raw1); got != hash1 {
		t.Fatalf("HashSessionToken(raw) = %q, want %q", got, hash1)
	}
	if len(hash1) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got %d", len(hash1))
	}

	raw2, hash2, err := NewSessionToken()
	if err != nil {
		t.Fatalf("second NewSessionToken failed: %v", err)
	}
	if raw1 == raw2 || hash1 == hash2 {
		t.Fatal("expected unique tokens on consecutive calls")
	}
}
