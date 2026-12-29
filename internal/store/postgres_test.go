package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestPostgresUserStore(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Fatal("DATABASE_URL environment variable not set")
	}

	ctx := context.Background()
	s, err := NewPostgresUserStore(ctx, dbURL)
	if err != nil {
		t.Fatalf("NewPostgresUserStore failed: %v", err)
	}
	defer s.Close()

	email := fmt.Sprintf("PgTest-%d@Example.com", time.Now().UnixNano())
	u, err := s.CreateUser(ctx, email, "hash123")
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	t.Cleanup(func() {
		_, _ = s.pool.Exec(context.Background(), "DELETE FROM users WHERE id = $1", u.ID)
	})

	if u.ID == "" || u.CreatedAt.IsZero() {
		t.Fatalf("expected generated ID and CreatedAt, got %+v", u)
	}

	// Duplicate email (normalized) -> ErrEmailTaken.
	if _, err := s.CreateUser(ctx, "  "+email+" ", "hash456"); !errors.Is(err, ErrEmailTaken) {
		t.Fatalf("expected ErrEmailTaken, got %v", err)
	}

	// Lookup by email (case-insensitive).
	gotByEmail, err := s.GetUserByEmail(ctx, email)
	if err != nil {
		t.Fatalf("GetUserByEmail failed: %v", err)
	}
	if gotByEmail.ID != u.ID {
		t.Fatalf("GetUserByEmail ID = %q, want %q", gotByEmail.ID, u.ID)
	}

	// Lookup by ID.
	gotByID, err := s.GetUserByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("GetUserByID failed: %v", err)
	}
	if gotByID.Email != u.Email {
		t.Fatalf("GetUserByID Email = %q, want %q", gotByID.Email, u.Email)
	}

	// Missing user lookups -> ErrUserNotFound.
	if _, err := s.GetUserByEmail(ctx, "missing@example.com"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound by email, got %v", err)
	}
	if _, err := s.GetUserByID(ctx, "00000000-0000-0000-0000-000000000000"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound by ID, got %v", err)
	}
}
