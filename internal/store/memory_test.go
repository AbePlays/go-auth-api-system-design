package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMemoryStoreUsers(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	u, err := s.CreateUser(ctx, "  Alice@Example.com ", "hash1")
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	if u.ID == "" {
		t.Fatal("expected non-empty user ID")
	}
	if u.Email != "alice@example.com" {
		t.Fatalf("expected normalized email alice@example.com, got %q", u.Email)
	}

	// Duplicate email (different case/whitespace) must fail with ErrEmailTaken.
	if _, err := s.CreateUser(ctx, "ALICE@example.com", "hash2"); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("expected ErrEmailTaken, got %v", err)
	}

	// Lookup by email (case-insensitive).
	gotByEmail, err := s.GetUserByEmail(ctx, "Alice@Example.com")
	if err != nil {
		t.Fatalf("GetUserByEmail failed: %v", err)
	}
	if gotByEmail.ID != u.ID {
		t.Fatalf("expected ID %q, got %q", u.ID, gotByEmail.ID)
	}

	// Lookup by ID.
	gotByID, err := s.GetUserByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUserByID failed: %v", err)
	}
	if gotByID.Email != u.Email {
		t.Fatalf("expected email %q, got %q", u.Email, gotByID.Email)
	}

	// Missing user lookups.
	if _, err := s.GetUserByEmail(ctx, "nobody@example.com"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound by email, got %v", err)
	}
	if _, err := s.GetUserByID(ctx, "missing-id"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound by ID, got %v", err)
	}
}

func TestMemoryStoreSessions(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	if err := s.CreateSession(ctx, "tok1", "user1", time.Hour); err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	sess, err := s.GetSession(ctx, "tok1")
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if sess.UserID != "user1" || sess.TokenHash != "tok1" {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// Missing session.
	if _, err := s.GetSession(ctx, "missing"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}

	// Expired session.
	if err := s.CreateSession(ctx, "expired", "user1", -time.Second); err != nil {
		t.Fatalf("CreateSession expired failed: %v", err)
	}
	if _, err := s.GetSession(ctx, "expired"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound for expired session, got %v", err)
	}

	// DeleteSession (including idempotent delete of missing token).
	if err := s.DeleteSession(ctx, "tok1"); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	if _, err := s.GetSession(ctx, "tok1"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after delete, got %v", err)
	}
	if err := s.DeleteSession(ctx, "tok1"); err != nil {
		t.Fatalf("idempotent DeleteSession failed: %v", err)
	}

	// DeleteUserSessions deletes all sessions for target user only.
	_ = s.CreateSession(ctx, "u1-a", "user1", time.Hour)
	_ = s.CreateSession(ctx, "u1-b", "user1", time.Hour)
	_ = s.CreateSession(ctx, "u2-a", "user2", time.Hour)

	if err := s.DeleteUserSessions(ctx, "user1"); err != nil {
		t.Fatalf("DeleteUserSessions failed: %v", err)
	}
	if _, err := s.GetSession(ctx, "u1-a"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected u1-a deleted, got %v", err)
	}
	if _, err := s.GetSession(ctx, "u1-b"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected u1-b deleted, got %v", err)
	}
	if _, err := s.GetSession(ctx, "u2-a"); err != nil {
		t.Fatalf("expected u2-a to remain, got %v", err)
	}
}
