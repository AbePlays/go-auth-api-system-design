package store

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

type RedisSessionStore struct {
	client *redis.Client
}

func NewRedisSessionStore(client *redis.Client) *RedisSessionStore {
	return &RedisSessionStore{client: client}
}

func sessionKey(tokenHash string) string {
	return "session:" + tokenHash
}

func userSessionsKey(userID string) string {
	return "user_sessions:" + userID
}

func (s *RedisSessionStore) CreateSession(ctx context.Context, tokenHash, userID string, ttl time.Duration) error {
	pipe := s.client.TxPipeline()
	pipe.Set(ctx, sessionKey(tokenHash), userID, ttl)
	pipe.SAdd(ctx, userSessionsKey(userID), tokenHash)
	pipe.Expire(ctx, userSessionsKey(userID), ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *RedisSessionStore) GetSession(ctx context.Context, tokenHash string) (Session, error) {
	userID, err := s.client.Get(ctx, sessionKey(tokenHash)).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return Session{}, ErrSessionNotFound
		}
		return Session{}, err
	}
	return Session{TokenHash: tokenHash, UserID: userID}, nil
}

func (s *RedisSessionStore) DeleteSession(ctx context.Context, tokenHash string) error {
	userID, err := s.client.Get(ctx, sessionKey(tokenHash)).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}

	pipe := s.client.TxPipeline()
	pipe.Del(ctx, sessionKey(tokenHash))
	if userID != "" {
		pipe.SRem(ctx, userSessionsKey(userID), tokenHash)
	}
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisSessionStore) DeleteUserSessions(ctx context.Context, userID string) error {
	hashes, err := s.client.SMembers(ctx, userSessionsKey(userID)).Result()
	if err != nil {
		return err
	}

	keys := make([]string, 0, len(hashes)+1)
	for _, h := range hashes {
		keys = append(keys, sessionKey(h))
	}
	keys = append(keys, userSessionsKey(userID))
	return s.client.Del(ctx, keys...).Err()
}
