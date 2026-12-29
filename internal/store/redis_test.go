package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisSessionStore(t *testing.T) {
	redisURL := os.Getenv("REDIS_URL")
	if redisURL == "" {
		t.Fatal("REDIS_URL environment variable not set")
	}

	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		t.Fatalf("redis.ParseURL failed: %v", err)
	}
	client := redis.NewClient(opts)
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	if err := client.Ping(ctx).Err(); err != nil {
		t.Fatalf("redis ping failed: %v", err)
	}
	s := NewRedisSessionStore(client)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	user1 := "user1-" + suffix
	user2 := "user2-" + suffix
	tok1 := "tok1-" + suffix
	tok2 := "tok2-" + suffix
	tok3 := "tok3-" + suffix

	t.Cleanup(func() {
		_ = s.DeleteUserSessions(context.Background(), user1)
		_ = s.DeleteUserSessions(context.Background(), user2)
	})

	if err := s.CreateSession(ctx, tok1, user1, time.Minute); err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	sess, err := s.GetSession(ctx, tok1)
	if err != nil {
		t.Fatalf("GetSession failed: %v", err)
	}
	if sess.UserID != user1 || sess.TokenHash != tok1 {
		t.Fatalf("unexpected session: %+v", sess)
	}

	if _, err := s.GetSession(ctx, "missing-"+suffix); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}

	if err := s.DeleteSession(ctx, tok1); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	if _, err := s.GetSession(ctx, tok1); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound after delete, got %v", err)
	}
	if err := s.DeleteSession(ctx, tok1); err != nil {
		t.Fatalf("idempotent DeleteSession failed: %v", err)
	}

	// DeleteUserSessions deletes all sessions for user1 only.
	_ = s.CreateSession(ctx, tok1, user1, time.Minute)
	_ = s.CreateSession(ctx, tok2, user1, time.Minute)
	_ = s.CreateSession(ctx, tok3, user2, time.Minute)

	if err := s.DeleteUserSessions(ctx, user1); err != nil {
		t.Fatalf("DeleteUserSessions failed: %v", err)
	}
	if _, err := s.GetSession(ctx, tok1); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected tok1 deleted, got %v", err)
	}
	if _, err := s.GetSession(ctx, tok2); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected tok2 deleted, got %v", err)
	}
	if _, err := s.GetSession(ctx, tok3); err != nil {
		t.Fatalf("expected tok3 to remain, got %v", err)
	}
}
