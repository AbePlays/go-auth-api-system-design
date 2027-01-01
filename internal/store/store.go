package store

import (
	"context"
	"errors"
	"time"
)

var (
	ErrAuthorizationCodeInvalid   = errors.New("authorization code is invalid or expired")
	ErrAuthorizationClientInvalid = errors.New("authorization client is invalid")
	ErrEmailTaken                 = errors.New("email already registered")
	ErrSessionNotFound            = errors.New("session not found")
	ErrUserNotFound               = errors.New("user not found")
)

type User struct {
	ID           string
	Email        string
	PasswordHash string
	CreatedAt    time.Time
}

type Session struct {
	TokenHash string
	UserID    string
	ExpiresAt time.Time
}

type UserStore interface {
	CreateUser(ctx context.Context, email, passwordHash string) (User, error)
	GetUserByEmail(ctx context.Context, email string) (User, error)
	GetUserByID(ctx context.Context, id string) (User, error)
}

type SessionStore interface {
	CreateSession(ctx context.Context, tokenHash, userID string, ttl time.Duration) error
	GetSession(ctx context.Context, tokenHash string) (Session, error)
	DeleteSession(ctx context.Context, tokenHash string) error
	DeleteUserSessions(ctx context.Context, userID string) error
}

type AuthorizationClient struct {
	ID         string
	SecretHash string
	Disabled   bool
}

type AuthorizationCodeStore interface {
	GetAuthorizationClient(ctx context.Context, clientID string) (AuthorizationClient, error)
	IsRedirectURIAllowed(ctx context.Context, clientID, redirectURI string) error
	CreateAuthorizationCode(ctx context.Context, codeHash, clientID, redirectURI, codeChallenge, userID string, ttl time.Duration) error
	ConsumeAuthorizationCode(ctx context.Context, codeHash, clientID, redirectURI, codeChallenge string) (string, error)
}
