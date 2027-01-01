package store

import (
	"context"
	"errors"
	"time"

	"github.com/AbePlays/go-auth-api-system-design/internal/utils"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresUserStore struct {
	pool *pgxpool.Pool
}

func NewPostgresUserStore(ctx context.Context, databaseURL string) (*PostgresUserStore, error) {
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &PostgresUserStore{pool: pool}, nil
}

func (s *PostgresUserStore) Close() {
	s.pool.Close()
}

func (s *PostgresUserStore) CreateUser(ctx context.Context, email, passwordHash string) (User, error) {
	email = utils.NormalizeEmail(email)

	var u User
	err := s.pool.QueryRow(ctx,
		`INSERT INTO users (email, password_hash) VALUES ($1, $2)
		 RETURNING id, email, password_hash, created_at`,
		email, passwordHash,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return User{}, ErrEmailTaken
		}
		return User{}, err
	}

	return u, nil
}

func (s *PostgresUserStore) GetUserByEmail(ctx context.Context, email string) (User, error) {
	return s.queryUser(ctx,
		`SELECT id, email, password_hash, created_at FROM users WHERE email = $1`,
		utils.NormalizeEmail(email),
	)
}

func (s *PostgresUserStore) GetUserByID(ctx context.Context, id string) (User, error) {
	return s.queryUser(ctx,
		`SELECT id, email, password_hash, created_at FROM users WHERE id = $1`,
		id,
	)
}

func (s *PostgresUserStore) queryUser(ctx context.Context, query, arg string) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx, query, arg).Scan(&u.ID, &u.Email, &u.PasswordHash, &u.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return User{}, ErrUserNotFound
		}
		return User{}, err
	}
	return u, nil
}

func (s *PostgresUserStore) RegisterAuthorizationClient(ctx context.Context, clientID, secretHash string, redirectURIs []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx,
		`INSERT INTO authorization_clients (client_id, client_secret_hash) VALUES ($1, $2)`,
		clientID, secretHash,
	); err != nil {
		return err
	}
	for _, redirectURI := range redirectURIs {
		if _, err := tx.Exec(ctx,
			`INSERT INTO authorization_client_redirect_uris (client_id, redirect_uri) VALUES ($1, $2)`,
			clientID, redirectURI,
		); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *PostgresUserStore) GetAuthorizationClient(ctx context.Context, clientID string) (AuthorizationClient, error) {
	var client AuthorizationClient
	var disabledAt *time.Time
	err := s.pool.QueryRow(ctx,
		`SELECT client_id, client_secret_hash, disabled_at
		 FROM authorization_clients WHERE client_id = $1`, clientID,
	).Scan(&client.ID, &client.SecretHash, &disabledAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return AuthorizationClient{}, ErrAuthorizationClientInvalid
		}
		return AuthorizationClient{}, err
	}
	client.Disabled = disabledAt != nil
	return client, nil
}

func (s *PostgresUserStore) IsRedirectURIAllowed(ctx context.Context, clientID, redirectURI string) error {
	var allowed bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM authorization_client_redirect_uris
			WHERE client_id = $1 AND redirect_uri = $2
		)`, clientID, redirectURI,
	).Scan(&allowed)
	if err != nil {
		return err
	}
	if !allowed {
		return ErrAuthorizationClientInvalid
	}
	return nil
}

func (s *PostgresUserStore) CreateAuthorizationCode(ctx context.Context, codeHash, clientID, redirectURI, codeChallenge, userID string, ttl time.Duration) error {
	expiresAt := time.Now().Add(ttl)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO auth_codes (code_hash, client_id, redirect_uri, code_challenge, user_id, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		codeHash, clientID, redirectURI, codeChallenge, userID, expiresAt,
	)
	return err
}

func (s *PostgresUserStore) ConsumeAuthorizationCode(ctx context.Context, codeHash, clientID, redirectURI, codeChallenge string) (string, error) {
	var userID string
	err := s.pool.QueryRow(ctx,
		`UPDATE auth_codes SET consumed_at = NOW()
		 WHERE code_hash = $1 AND client_id = $2 AND redirect_uri = $3 AND code_challenge = $4
		   AND consumed_at IS NULL AND expires_at > NOW()
		 RETURNING user_id`,
		codeHash, clientID, redirectURI, codeChallenge,
	).Scan(&userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrAuthorizationCodeInvalid
		}
		return "", err
	}
	return userID, nil
}
