package config

import (
	"testing"
	"time"
)

func setValidEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PORT", "8080")
	t.Setenv("DATABASE_URL", "postgres://postgres:postgres@localhost:5432/authapi?sslmode=disable")
	t.Setenv("REDIS_URL", "redis://localhost:6379/0")
	t.Setenv("SESSION_TTL_HOURS", "24")
	t.Setenv("COOKIE_SECURE", "false")
}

func TestLoadValid(t *testing.T) {
	setValidEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if cfg.Port != "8080" ||
		cfg.DatabaseURL != "postgres://postgres:postgres@localhost:5432/authapi?sslmode=disable" ||
		cfg.RedisURL != "redis://localhost:6379/0" ||
		cfg.SessionTTL != 24*time.Hour ||
		cfg.CookieSecure {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestLoadMissing(t *testing.T) {
	for _, key := range []string{"PORT", "DATABASE_URL", "REDIS_URL", "SESSION_TTL_HOURS", "COOKIE_SECURE"} {
		setValidEnv(t)
		t.Setenv(key, "")
		if _, err := Load(); err == nil {
			t.Fatalf("expected error when %s is missing", key)
		}
	}
}

func TestLoadBadSessionTTL(t *testing.T) {
	for _, v := range []string{"abc", "0", "-1"} {
		setValidEnv(t)
		t.Setenv("SESSION_TTL_HOURS", v)
		if _, err := Load(); err == nil {
			t.Fatalf("expected error for SESSION_TTL_HOURS=%q", v)
		}
	}
}

func TestLoadBadCookieSecure(t *testing.T) {
	setValidEnv(t)
	t.Setenv("COOKIE_SECURE", "notabool")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for invalid COOKIE_SECURE")
	}
}
