package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"

	"github.com/AbePlays/go-auth-api-system-design/internal/api"
	"github.com/AbePlays/go-auth-api-system-design/internal/config"
	"github.com/AbePlays/go-auth-api-system-design/internal/limiter"
	"github.com/AbePlays/go-auth-api-system-design/internal/store"
	"github.com/redis/go-redis/v9"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("invalid config", "error", err)
		os.Exit(1)
	}

	ctx := context.Background()
	users, err := store.NewPostgresUserStore(ctx, cfg.DatabaseURL)
	if err != nil {
		slog.Error("postgres connect failed", "error", err)
		os.Exit(1)
	}
	defer users.Close()

	redisOpts, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		slog.Error("invalid redis url", "error", err)
		os.Exit(1)
	}
	redisClient := redis.NewClient(redisOpts)
	if err := redisClient.Ping(ctx).Err(); err != nil {
		_ = redisClient.Close()
		slog.Error("redis connect failed", "error", err)
		os.Exit(1)
	}
	defer func() { _ = redisClient.Close() }()

	sessions := store.NewRedisSessionStore(redisClient)
	limiters, err := limiter.New(redisClient)
	if err != nil {
		slog.Error("limiter init failed", "error", err)
		os.Exit(1)
	}
	h := api.New(users, users, sessions, limiters, cfg.SessionTTL, cfg.CookieSecure)

	slog.Info("listening", "port", cfg.Port)
	if err := http.ListenAndServe(":"+cfg.Port, h.Routes()); err != nil {
		slog.Error("server failed", "error", err)
		os.Exit(1)
	}
}
