package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Port         string
	DatabaseURL  string
	RedisURL     string
	SessionTTL   time.Duration
	CookieSecure bool
}

func requireEnv(key string) (string, error) {
	v := os.Getenv(key)
	if v == "" {
		return "", fmt.Errorf("%s environment variable not set", key)
	}
	return v, nil
}

func Load() (Config, error) {
	port, err := requireEnv("PORT")
	if err != nil {
		return Config{}, err
	}

	dbURL, err := requireEnv("DATABASE_URL")
	if err != nil {
		return Config{}, err
	}

	redisURL, err := requireEnv("REDIS_URL")
	if err != nil {
		return Config{}, err
	}

	ttlStr, err := requireEnv("SESSION_TTL_HOURS")
	if err != nil {
		return Config{}, err
	}
	ttlHours, err := strconv.Atoi(ttlStr)
	if err != nil {
		return Config{}, fmt.Errorf("SESSION_TTL_HOURS must be an integer: %w", err)
	}
	if ttlHours <= 0 {
		return Config{}, fmt.Errorf("SESSION_TTL_HOURS must be > 0, got %d", ttlHours)
	}

	secureStr, err := requireEnv("COOKIE_SECURE")
	if err != nil {
		return Config{}, err
	}
	cookieSecure, err := strconv.ParseBool(secureStr)
	if err != nil {
		return Config{}, fmt.Errorf("COOKIE_SECURE must be a boolean: %w", err)
	}

	return Config{
		Port:         port,
		DatabaseURL:  dbURL,
		RedisURL:     redisURL,
		SessionTTL:   time.Duration(ttlHours) * time.Hour,
		CookieSecure: cookieSecure,
	}, nil
}
